//! Managed PostgreSQL instances of a tenant and their exports and imports (ADR-0080). An instance
//! is addressed by its workload id; exports and imports run on the instance's runner.

use std::collections::BTreeMap;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use http_body_util::BodyExt as _;
use opngw_database::backup::ObjectStore as _;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::realms::PageQuery;
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::domain::Permission;
use crate::postgres::{Instance, MAX_IMPORT_BYTES};
use crate::store::PostgresJob;

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route("/tenants/{tenant}/postgres", get(list).post(create))
        .route(
            "/tenants/{tenant}/postgres/{instance}",
            get(read).patch(update).delete(remove),
        )
        .route(
            "/tenants/{tenant}/postgres/{instance}/connection",
            post(connection),
        )
        .route(
            "/tenants/{tenant}/postgres/{instance}/restore",
            post(restore),
        )
        .route("/tenants/{tenant}/postgres/{instance}/jobs", get(jobs))
        .route("/tenants/{tenant}/postgres/{instance}/jobs/{job}", get(job))
        .route(
            "/tenants/{tenant}/postgres/{instance}/exports",
            post(export),
        )
        .route(
            "/tenants/{tenant}/postgres/{instance}/exports/{job}/download",
            get(download),
        )
        .route(
            "/tenants/{tenant}/postgres/{instance}/imports",
            post(import),
        )
}

/// The application that declares an instance.
#[derive(Debug, Serialize, ToSchema)]
pub struct PostgresApplicationRef {
    pub id: Uuid,
    pub name: String,
}

/// What the backups of an instance cover (ADR-0069, ADR-0070).
#[derive(Debug, Serialize, ToSchema)]
pub struct PostgresBackupsView {
    /// Start of the newest base backup (RFC 3339); none yet: null.
    pub latest_base_backup_at: Option<String>,
    /// Earliest time a point-in-time restore can go back to.
    pub oldest_restorable_at: Option<String>,
}

/// How clients reach a standalone database (ADR-0081).
#[derive(Debug, Serialize, ToSchema)]
pub struct PostgresEndpointView {
    /// Public host on the gateways' PostgreSQL listener; null without `[hosting]
    /// postgres_domain` (not reachable from outside then).
    pub host: Option<String>,
    pub port: u16,
    /// Client networks allowed; empty: any.
    pub allow: Vec<String>,
    pub created_at: String,
}

/// A managed PostgreSQL instance.
#[derive(Debug, Serialize, ToSchema)]
pub struct PostgresInstanceView {
    /// Instance id (its workload id): stable per application, environment and resource, or per
    /// standalone database (`pg-…`).
    pub id: String,
    /// `application` (a resource of an application environment) or `standalone`.
    pub kind: &'static str,
    /// The application's resource name, or the standalone database's name; an import needs it as
    /// confirmation.
    pub resource: String,
    /// The declaring application (null for standalone databases).
    pub application: Option<PostgresApplicationRef>,
    /// The application environment (null for standalone databases).
    pub environment: Option<String>,
    /// Standalone databases only.
    pub endpoint: Option<PostgresEndpointView>,
    /// Major version.
    pub version: String,
    pub database: String,
    /// The owner role (migrations) and the application role.
    pub owner_user: String,
    pub user: String,
    /// `default` or `explicit` (ADR-0068).
    pub grants: &'static str,
    /// Whether the instance is meant to run: the environment has a live deployment, or it is a
    /// standalone database (only then exports and imports run).
    pub deployed: bool,
    /// State of the container as its runner reported it; null when there is none.
    pub state: Option<String>,
    pub backups: PostgresBackupsView,
    pub last_export: Option<PostgresJobView>,
    pub last_import: Option<PostgresJobView>,
}

/// A page of instances.
#[derive(Debug, Serialize, ToSchema)]
pub struct PostgresInstancePage {
    /// By application, environment and resource.
    pub instances: Vec<PostgresInstanceView>,
    pub total: i64,
}

/// An export or import.
#[derive(Debug, Serialize, ToSchema)]
pub struct PostgresJobView {
    pub id: Uuid,
    /// Instance id.
    pub instance: String,
    /// `export` or `import`.
    pub kind: String,
    /// `custom` (`pg_dump -Fc`) or `sql` (plain SQL; imports only).
    pub format: String,
    /// `pending`, `running`, `succeeded` or `failed`.
    pub status: String,
    /// Why it failed.
    pub message: Option<String>,
    /// Size of the export, or of the uploaded file.
    pub bytes: Option<u64>,
    /// Name of the uploaded file (imports).
    pub file_name: Option<String>,
    pub requested_by: Option<Uuid>,
    pub created_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    /// When the export's file is removed.
    pub expires_at: Option<String>,
    /// Whether the export can be downloaded now.
    pub downloadable: bool,
}

/// A page of jobs.
#[derive(Debug, Serialize, ToSchema)]
pub struct PostgresJobPage {
    /// Newest first.
    pub jobs: Vec<PostgresJobView>,
    pub total: i64,
}

fn job_view(job: PostgresJob) -> PostgresJobView {
    let now = crate::clock::now();
    PostgresJobView {
        downloadable: job.kind == "export"
            && job.status == "succeeded"
            && !job.file_removed
            && job.expires_at.is_some_and(|at| at > now),
        id: job.id,
        instance: job.workload_id,
        kind: job.kind,
        format: job.format,
        status: job.status,
        message: job.message,
        bytes: job.bytes,
        file_name: job.file_name,
        requested_by: job.requested_by,
        created_at: crate::clock::format(job.created_at),
        started_at: job.started_at.map(crate::clock::format),
        finished_at: job.finished_at.map(crate::clock::format),
        expires_at: job.expires_at.map(crate::clock::format),
    }
}

async fn views(
    state: &AppStateRef,
    tenant: Uuid,
    instances: Vec<Instance>,
) -> ApiResult<Vec<PostgresInstanceView>> {
    let bucket = crate::postgres::bucket(state)
        .await
        .unwrap_or_else(|error| {
            tracing::error!(error, "cannot open the PostgreSQL backup bucket");
            None
        });
    let mut latest: BTreeMap<(String, String), PostgresJob> = state
        .databases
        .latest_postgres_jobs(tenant)
        .await?
        .into_iter()
        .map(|j| ((j.workload_id.clone(), j.kind.clone()), j))
        .collect();
    let port = state
        .hosting_config
        .as_ref()
        .map_or(5432, |h| h.postgres_port);
    // Container states of replica 0 by workload, per application or standalone database.
    let mut containers: BTreeMap<Option<Uuid>, BTreeMap<String, String>> = BTreeMap::new();
    let mut out = Vec::new();
    for instance in instances {
        let application = instance.application().map(|(id, ..)| id);
        if let std::collections::btree_map::Entry::Vacant(entry) = containers.entry(application) {
            let list = match application {
                Some(id) => state.runners.application_containers(id).await?,
                None => state.runners.standalone_containers(tenant).await?,
            };
            entry.insert(
                list.into_iter()
                    .filter(|c| c.replica == 0)
                    .map(|c| (c.workload_id, c.state))
                    .collect(),
            );
        }
        let deployed = match instance.application() {
            Some((id, _, environment)) => state
                .hosting
                .live_app_deployment(id, environment)
                .await?
                .is_some(),
            None => true,
        };
        let backups =
            crate::postgres::instance_backups(bucket.as_ref(), &instance.workload_id).await;
        let (owner_user, user) = instance.roles();
        let endpoint = instance.standalone().map(|s| PostgresEndpointView {
            host: s.host.clone(),
            port,
            allow: s.allow.clone(),
            created_at: crate::clock::format(s.created_at),
        });
        out.push(PostgresInstanceView {
            kind: if application.is_some() {
                "application"
            } else {
                "standalone"
            },
            application: instance
                .application()
                .map(|(id, name, _)| PostgresApplicationRef {
                    id,
                    name: name.to_owned(),
                }),
            environment: instance.application().map(|(.., e)| e.to_owned()),
            endpoint,
            deployed,
            state: containers
                .get(&application)
                .and_then(|c| c.get(&instance.workload_id))
                .cloned(),
            last_export: latest
                .remove(&(instance.workload_id.clone(), "export".to_owned()))
                .map(job_view),
            last_import: latest
                .remove(&(instance.workload_id.clone(), "import".to_owned()))
                .map(job_view),
            id: instance.workload_id,
            resource: instance.resource,
            version: instance.version,
            database: instance.database,
            owner_user,
            user,
            grants: match instance.grants {
                opngw_core::manifest::Grants::Explicit => "explicit",
                opngw_core::manifest::Grants::Default => "default",
            },
            backups: PostgresBackupsView {
                latest_base_backup_at: backups.latest_base.map(crate::clock::format),
                oldest_restorable_at: backups.oldest_restorable.map(crate::clock::format),
            },
        });
    }
    Ok(out)
}

/// Sort and search key: application name (empty for standalone databases), environment,
/// resource.
fn key(i: &Instance) -> (String, String, String) {
    i.application().map_or_else(
        || (String::new(), String::new(), i.resource.clone()),
        |(_, name, environment)| (name.to_owned(), environment.to_owned(), i.resource.clone()),
    )
}

/// The tenant's instance of this id.
async fn instance(state: &AppStateRef, tenant: Uuid, id: &str) -> ApiResult<Instance> {
    crate::postgres::tenant_instances(state, tenant)
        .await?
        .into_iter()
        .find(|i| i.workload_id == id)
        .ok_or_else(ApiError::not_found)
}

/// The tenant's managed PostgreSQL instances: its standalone databases (first) and one per
/// environment and PostgreSQL resource of its applications. `q` matches the application,
/// environment, resource or database name.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/postgres", tag = "databases",
    params(("tenant" = Uuid, Path), PageQuery),
    responses((status = 200, body = PostgresInstancePage)))]
pub async fn list(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<PostgresInstancePage>> {
    tenant_scope(&state, &authed, tenant).await?;
    let (offset, limit) = query.range();
    let needle = query.q.to_lowercase();
    let mut all: Vec<Instance> = crate::postgres::tenant_instances(&state, tenant)
        .await?
        .into_iter()
        .filter(|i| {
            let (application, environment, resource) = key(i);
            needle.is_empty()
                || [application, environment, resource]
                    .iter()
                    .any(|n| n.to_lowercase().contains(&needle))
        })
        .collect();
    all.sort_by_key(key);
    let total = i64::try_from(all.len()).unwrap_or(i64::MAX);
    let page: Vec<Instance> = all
        .into_iter()
        .skip(usize::try_from(offset).unwrap_or(0))
        .take(usize::try_from(limit).unwrap_or(0))
        .collect();
    Ok(Json(PostgresInstancePage {
        instances: views(&state, tenant, page).await?,
        total,
    }))
}

/// One instance.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/postgres/{instance}", tag = "databases",
    params(("tenant" = Uuid, Path), ("instance" = String, Path)),
    responses((status = 200, body = PostgresInstanceView)))]
pub async fn read(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
) -> ApiResult<Json<PostgresInstanceView>> {
    tenant_scope(&state, &authed, tenant).await?;
    let found = instance(&state, tenant, &id).await?;
    let view = views(&state, tenant, vec![found])
        .await?
        .pop()
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(view))
}

/// Exports and imports of an instance, newest first.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/postgres/{instance}/jobs", tag = "databases",
    params(("tenant" = Uuid, Path), ("instance" = String, Path), PageQuery),
    responses((status = 200, body = PostgresJobPage)))]
pub async fn jobs(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<PostgresJobPage>> {
    tenant_scope(&state, &authed, tenant).await?;
    let (offset, limit) = query.range();
    let (list, total) = state
        .databases
        .postgres_jobs(tenant, &id, offset, limit)
        .await?;
    if total == 0 {
        // Unknown instances are not found; known ones without jobs have an empty page.
        instance(&state, tenant, &id).await?;
    }
    Ok(Json(PostgresJobPage {
        jobs: list.into_iter().map(job_view).collect(),
        total,
    }))
}

async fn find_job(
    state: &AppStateRef,
    tenant: Uuid,
    id: &str,
    job: Uuid,
) -> ApiResult<PostgresJob> {
    state
        .databases
        .postgres_job(tenant, job)
        .await?
        .filter(|j| j.workload_id == id)
        .ok_or_else(ApiError::not_found)
}

/// One export or import (poll it until it is `succeeded` or `failed`).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/postgres/{instance}/jobs/{job}",
    tag = "databases",
    params(("tenant" = Uuid, Path), ("instance" = String, Path), ("job" = Uuid, Path)),
    responses((status = 200, body = PostgresJobView)))]
pub async fn job(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, job)): Path<(Uuid, String, Uuid)>,
) -> ApiResult<Json<PostgresJobView>> {
    tenant_scope(&state, &authed, tenant).await?;
    Ok(Json(job_view(find_job(&state, tenant, &id, job).await?)))
}

fn busy() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "busy",
        "another export or import of this database is pending or running",
    )
}

/// Checks that the instance runs and has no active job, and that backups are configured; returns
/// the bucket.
async fn ready(
    state: &AppStateRef,
    tenant: Uuid,
    instance: &Instance,
) -> ApiResult<opngw_database::s3::S3Store> {
    let bucket = crate::postgres::bucket(state)
        .await
        .map_err(|e| ApiError::internal(&e))?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "not_configured",
                "PostgreSQL backups are not configured ([hosting] backup_endpoint)",
            )
        })?;
    let deployed = match instance.application() {
        Some((id, _, environment)) => state
            .hosting
            .live_app_deployment(id, environment)
            .await?
            .is_some(),
        None => true,
    };
    if !deployed {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "not_deployed",
            "the environment has no live deployment, so the database does not run",
        ));
    }
    let (jobs, _) = state
        .databases
        .postgres_jobs(tenant, &instance.workload_id, 0, 1)
        .await?;
    if jobs.first().is_some_and(PostgresJob::active) {
        return Err(busy());
    }
    Ok(bucket)
}

/// The audit entry of an action on an instance's data: `application.postgres.<action>` on the
/// application, or `postgres.<action>` on a standalone database.
fn job_audit(
    authed: &Authed,
    (org, tenant): (Uuid, Uuid),
    instance: &Instance,
    action: &str,
    after: serde_json::Value,
) -> crate::audit::AuditEntry {
    let (name, subject, mut details) = match instance.application() {
        Some((id, _, environment)) => (
            match action {
                "export" => "application.postgres.export",
                "import" => "application.postgres.import",
                _ => "application.postgres.export.download",
            },
            format!("application:{id}"),
            serde_json::json!({ "environment": environment, "resource": instance.resource }),
        ),
        None => (
            match action {
                "export" => "postgres.export",
                "import" => "postgres.import",
                _ => "postgres.export.download",
            },
            format!("postgres:{}", instance.workload_id),
            serde_json::json!({ "name": instance.resource }),
        ),
    };
    if let (Some(details), serde_json::Value::Object(more)) = (details.as_object_mut(), after) {
        details.extend(more);
    }
    audit(authed, org, tenant, name, subject).after(details)
}

fn new_job(
    authed: &Authed,
    tenant: Uuid,
    instance: &Instance,
    kind: &str,
    format: &str,
) -> PostgresJob {
    PostgresJob {
        id: Uuid::new_v4(),
        tenant_id: tenant,
        workload_id: instance.workload_id.clone(),
        application: instance
            .application()
            .map(|(id, _, environment)| (id, environment.to_owned(), instance.resource.clone())),
        kind: kind.to_owned(),
        format: format.to_owned(),
        status: "pending".to_owned(),
        script: if kind == "export" {
            crate::postgres::export_script(instance)
        } else {
            crate::postgres::import_script(instance, format)
        },
        bytes: None,
        file_name: None,
        message: None,
        node_id: None,
        requested_by: Some(authed.actor.user.id),
        created_at: crate::clock::now(),
        started_at: None,
        finished_at: None,
        expires_at: None,
        file_removed: false,
    }
}

/// Exports the database in `pg_dump`'s custom format without interrupting it. The export runs on
/// the instance's runner; poll the job and download the file within seven days. Gives all data
/// away, so it needs `config:deploy` like a restore.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/postgres/{instance}/exports",
    tag = "databases", params(("tenant" = Uuid, Path), ("instance" = String, Path)),
    responses((status = 201, body = PostgresJobView)))]
pub async fn export(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
) -> ApiResult<(StatusCode, Json<PostgresJobView>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let found = instance(&state, tenant, &id).await?;
    ready(&state, tenant, &found).await?;
    let job = new_job(&authed, tenant, &found, "export", "custom");
    let entry = job_audit(
        &authed,
        (org, tenant),
        &found,
        "export",
        serde_json::json!({ "job": job.id }),
    );
    state
        .databases
        .create_postgres_job(&job, entry)
        .await
        .map_err(|e| match e {
            crate::store::StoreError::Conflict => busy(),
            e => e.into(),
        })?;
    state.runner_hub.notify();
    Ok((StatusCode::CREATED, Json(job_view(job))))
}

/// Streams a file as a download and removes it afterwards.
async fn attachment(file: TempFile, filename: &str) -> ApiResult<Response> {
    let mut opened = tokio::fs::File::open(&file.0)
        .await
        .map_err(|e| ApiError::internal(&e))?;
    let length = opened
        .metadata()
        .await
        .map_err(|e| ApiError::internal(&e))?
        .len();
    // The file is read while the response streams and removed afterwards.
    let (tx, rx) =
        tokio::sync::mpsc::channel::<Result<hyper::body::Frame<bytes::Bytes>, std::io::Error>>(4);
    tokio::spawn(async move {
        let _file = file;
        loop {
            let mut chunk = vec![0u8; 256 * 1024];
            match opened.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    chunk.truncate(n);
                    if tx
                        .send(Ok(hyper::body::Frame::data(bytes::Bytes::from(chunk))))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(e)).await;
                    break;
                }
            }
        }
    });
    let body = Body::new(http_body_util::StreamBody::new(
        tokio_stream::wrappers::ReceiverStream::new(rx),
    ));
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
            (header::CONTENT_LENGTH, length.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
        ],
        body,
    )
        .into_response())
}

/// `20261203-141500` for file names.
fn compact(at: time::OffsetDateTime) -> String {
    let at = at.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

/// A file in the transfer directory, removed when dropped.
struct TempFile(std::path::PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn temp_file(state: &AppStateRef, kind: &str) -> ApiResult<TempFile> {
    tokio::fs::create_dir_all(&state.transfer_dir)
        .await
        .map_err(|e| ApiError::internal(&e))?;
    Ok(TempFile(state.transfer_dir.join(format!(
        "postgres-{kind}-{}",
        Uuid::new_v4().simple()
    ))))
}

/// Downloads a finished export (`application/octet-stream`, `pg_restore` reads it), named
/// `<application>-<environment>-<resource>-<time>.dump`. Audited.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/postgres/{instance}/exports/{job}/download",
    tag = "databases",
    params(("tenant" = Uuid, Path), ("instance" = String, Path), ("job" = Uuid, Path)),
    responses((status = 200, description = "the dump", content_type = "application/octet-stream")))]
pub async fn download(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, job)): Path<(Uuid, String, Uuid)>,
) -> ApiResult<Response> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let job = find_job(&state, tenant, &id, job).await?;
    if job.kind != "export" {
        return Err(ApiError::not_found());
    }
    if !job_view(job.clone()).downloadable {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "not_available",
            "the export has not succeeded or has expired",
        ));
    }
    let bucket = crate::postgres::bucket(&state)
        .await
        .map_err(|e| ApiError::internal(&e))?
        .ok_or_else(ApiError::not_found)?;
    let file = temp_file(&state, "export").await?;
    if !bucket
        .get_to_file(&job.key(), &file.0)
        .await
        .map_err(|e| ApiError::internal(&e))?
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "not_available",
            "the export's file is gone",
        ));
    }
    let name = match &job.application {
        Some((application, environment, resource)) => {
            let app = state
                .applications
                .application(tenant, *application)
                .await?
                .map_or_else(|| "database".to_owned(), |a| a.name);
            format!("{app}-{environment}-{resource}")
        }
        // A standalone database, by name while it exists.
        None => state
            .databases
            .postgres_instance_by_workload(&job.workload_id)
            .await?
            .map_or_else(|| job.workload_id.clone(), |i| i.name),
    };
    let filename = format!(
        "{name}-{}.dump",
        compact(job.finished_at.unwrap_or(job.created_at))
    );
    let entry = match &job.application {
        Some((application, ..)) => audit(
            &authed,
            org,
            tenant,
            "application.postgres.export.download",
            format!("application:{application}"),
        ),
        None => audit(
            &authed,
            org,
            tenant,
            "postgres.export.download",
            format!("postgres:{id}"),
        ),
    }
    .after(serde_json::json!({ "instance": id, "job": job.id }));
    state.store.record_audit(entry).await?;
    attachment(file, &filename).await
}

/// Confirmation and name of an import.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[serde(default)]
pub struct ImportQuery {
    /// The instance's resource name, typed by the person: the import replaces the database.
    pub confirm: String,
    /// Name of the uploaded file, shown with the job.
    pub file_name: Option<String>,
}

/// Replaces the database with a dump: the body is the file, raw (`application/octet-stream`, at
/// most 10 GiB), either `pg_dump -Fc` (custom format) or plain SQL. It is stored first; the import
/// then runs on the instance's runner as the owner role into a new database that replaces the old
/// one only if it succeeded. The state before stays reachable through a point-in-time restore.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/postgres/{instance}/imports",
    tag = "databases", params(("tenant" = Uuid, Path), ("instance" = String, Path), ImportQuery),
    request_body(content = Vec<u8>, content_type = "application/octet-stream"),
    responses((status = 201, body = PostgresJobView)))]
pub async fn import(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
    Query(query): Query<ImportQuery>,
    body: Body,
) -> ApiResult<(StatusCode, Json<PostgresJobView>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let found = instance(&state, tenant, &id).await?;
    if query.confirm.trim() != found.resource {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "confirmation_required",
            "confirm with the resource name: the import replaces the database",
        ));
    }
    let file_name: Option<String> = query
        .file_name
        .map(|n| n.chars().filter(|c| !c.is_control()).take(200).collect())
        .filter(|n: &String| !n.is_empty());
    let bucket = ready(&state, tenant, &found).await?;
    let file = temp_file(&state, "import").await?;
    let (written, start) = {
        let mut out = tokio::fs::File::create(&file.0)
            .await
            .map_err(|e| ApiError::internal(&e))?;
        let mut body = body;
        let mut written = 0u64;
        let mut start = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| ApiError::bad_request("the upload was interrupted"))?;
            if let Some(data) = frame.data_ref() {
                written += data.len() as u64;
                if written > MAX_IMPORT_BYTES {
                    return Err(ApiError::new(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "too_large",
                        "the dump is larger than 10 GiB",
                    ));
                }
                if start.len() < 5 {
                    start.extend_from_slice(&data[..data.len().min(5 - start.len())]);
                }
                out.write_all(data)
                    .await
                    .map_err(|e| ApiError::internal(&e))?;
            }
        }
        out.sync_all().await.map_err(|e| ApiError::internal(&e))?;
        (written, start)
    };
    if written == 0 {
        return Err(ApiError::bad_request("the dump is empty"));
    }
    let format = crate::postgres::format_of(&start);
    let mut job = new_job(&authed, tenant, &found, "import", format);
    job.bytes = Some(written);
    job.file_name = file_name;
    bucket
        .put_file(&job.key(), &file.0)
        .await
        .map_err(|e| ApiError::internal(&e))?;
    let entry = job_audit(
        &authed,
        (org, tenant),
        &found,
        "import",
        serde_json::json!({
            "job": job.id,
            "format": format,
            "bytes": written,
            "file_name": job.file_name,
        }),
    );
    if let Err(err) = state.databases.create_postgres_job(&job, entry).await {
        let _ = bucket.delete(vec![job.key()]).await;
        return Err(match err {
            crate::store::StoreError::Conflict => busy(),
            e => e.into(),
        });
    }
    state.runner_hub.notify();
    Ok((StatusCode::CREATED, Json(job_view(job))))
}

/// A new standalone database (ADR-0081).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PostgresCreateInput {
    /// 1–40 lowercase letters, digits and `-`, starting with a letter; unique in the tenant. The
    /// database is named after it (`-` becomes `_`), the roles `<name>_owner` and `<name>_app`.
    pub name: String,
    /// `16`, `17` or `18` (default `18`).
    #[serde(default)]
    pub version: Option<String>,
    /// `default` (the application role may use everything the owner creates) or `explicit`.
    #[serde(default)]
    pub grants: Option<String>,
    /// `default` or `bypass-rls` (the owner bypasses row-level security).
    #[serde(default)]
    pub owner: Option<String>,
    /// Client networks (CIDR) allowed through the gateway; empty or missing: any.
    #[serde(default)]
    pub allow: Vec<String>,
}

/// Changes of a standalone database.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PostgresUpdateInput {
    /// Client networks (CIDR) allowed through the gateway; empty: any.
    pub allow: Vec<String>,
}

/// Confirmation of a removal.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PostgresDeleteInput {
    /// The database's name.
    pub confirm: String,
}

/// A point in time to restore a standalone database to.
#[derive(Debug, Deserialize, ToSchema)]
#[schema(as = PostgresStandaloneRestoreInput)]
#[serde(deny_unknown_fields)]
pub struct PostgresRestoreInput {
    /// RFC 3339; within the last seven days (the backups kept).
    pub at: String,
}

/// How to connect to a standalone database, with its passwords.
#[derive(Serialize, ToSchema)]
pub struct PostgresConnectionView {
    /// Null without a public host.
    pub host: Option<String>,
    pub port: u16,
    pub database: String,
    /// Owner role (migrations, schema changes).
    pub owner_user: String,
    pub owner_password: String,
    /// Application role (row-level security applies to it).
    pub user: String,
    pub password: String,
    /// `postgres://…?sslmode=verify-full` URLs; null without a public host.
    pub owner_url: Option<String>,
    pub url: Option<String>,
}

impl std::fmt::Debug for PostgresConnectionView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresConnectionView")
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

fn invalid(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid", message)
}

fn networks(allow: &[String]) -> ApiResult<Vec<String>> {
    if allow.len() > 64 {
        return Err(invalid("at most 64 networks"));
    }
    allow
        .iter()
        .map(|n| {
            n.trim()
                .parse::<opngw_core::net::Network>()
                .map(|n| n.to_string())
                .map_err(|_| invalid(format!("{n:?} is not a network (CIDR)")))
        })
        .collect()
}

/// An approved runner with the fewest workloads.
async fn least_loaded_runner(state: &AppStateRef) -> ApiResult<Uuid> {
    let mut best: Option<(usize, Uuid)> = None;
    for node in state.config.nodes().await? {
        if node.role != opngw_core::NodeRole::Runner || !node.approved {
            continue;
        }
        let load = state.runners.assignment(node.id).await?.1.len();
        if best.is_none_or(|(least, _)| load < least) {
            best = Some((load, node.id));
        }
    }
    best.map(|(_, id)| id).ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "no_runner",
            "no approved runner node; join one with a runner setup key",
        )
    })
}

/// The tenant's standalone database of this id; application instances are changed through their
/// manifest.
async fn standalone(
    state: &AppStateRef,
    tenant: Uuid,
    id: &str,
) -> ApiResult<crate::store::PostgresInstance> {
    let instance = instance(state, tenant, id).await?;
    instance.standalone().cloned().ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "application_resource",
            "this database belongs to an application; change it in its manifest",
        )
    })
}

/// The public host of a new standalone database; none without `[hosting] postgres_domain`.
async fn public_host(
    state: &AppStateRef,
    (org, tenant): (Uuid, Uuid),
    name: &str,
) -> ApiResult<Option<String>> {
    let Some(domain) = state
        .hosting_config
        .as_ref()
        .and_then(|h| h.postgres_domain.as_ref())
    else {
        return Ok(None);
    };
    let t = state
        .store
        .tenant(tenant)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let o = state
        .store
        .organization(org)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Some(crate::postgres::standalone_host(
        name, &t.slug, &o.slug, domain,
    )))
}

/// The checked options of a new standalone database.
fn options(
    input: PostgresCreateInput,
) -> ApiResult<(
    String,
    String,
    opngw_core::manifest::Grants,
    opngw_core::manifest::Owner,
    Vec<String>,
)> {
    use opngw_core::manifest::{Grants, Owner, POSTGRES_DEFAULT, POSTGRES_VERSIONS};

    let name = input.name.trim().to_owned();
    if !crate::postgres::valid_name(&name) {
        return Err(invalid(
            "a name has 1–40 lowercase letters, digits and hyphens, starts with a letter and is \
             not postgres, template0, template1 or opngw…",
        ));
    }
    let version = input.version.unwrap_or_else(|| POSTGRES_DEFAULT.to_owned());
    if !POSTGRES_VERSIONS.contains(&version.as_str()) {
        return Err(invalid("version is 16, 17 or 18"));
    }
    let grants = match input.grants.as_deref() {
        None | Some("default") => Grants::Default,
        Some("explicit") => Grants::Explicit,
        Some(_) => return Err(invalid("grants is default or explicit")),
    };
    let owner = match input.owner.as_deref() {
        None | Some("default") => Owner::Default,
        Some("bypass-rls") => Owner::BypassRls,
        Some(_) => return Err(invalid("owner is default or bypass-rls")),
    };
    let allow = networks(&input.allow)?;
    Ok((name, version, grants, owner, allow))
}

/// Creates a standalone PostgreSQL database: it is placed on the runner with the fewest
/// workloads right away and reachable through the gateways' PostgreSQL listener once it runs
/// (`endpoint.host`, TLS only). Backups, point-in-time restore, export and import work as for
/// application databases.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/postgres", tag = "databases",
    request_body = PostgresCreateInput, params(("tenant" = Uuid, Path)),
    responses((status = 201, body = PostgresInstanceView)))]
pub async fn create(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<PostgresCreateInput>,
) -> ApiResult<(StatusCode, Json<PostgresInstanceView>)> {
    use opngw_core::manifest::{Grants, Owner};

    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let (name, version, grants, owner, allow) = options(input)?;
    let hosting = state.hosting_config.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "not_configured",
            "hosting is not configured ([hosting])",
        )
    })?;
    let image = hosting.postgres_images.get(&version).ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "not_configured",
            format!("PostgreSQL {version} is not configured ([hosting] postgres_images)"),
        )
    })?;
    let vault = state.vault.as_deref().ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "not_configured",
            "the vault is not configured",
        )
    })?;
    let host = public_host(&state, (org, tenant), &name).await?;
    let node = least_loaded_runner(&state).await?;
    let id = Uuid::new_v4();
    let spec =
        crate::postgres::standalone_workload((id, tenant), &name, &version, (grants, owner), image);
    let sealed = crate::postgres::seal_passwords(vault, id, &crate::postgres::new_passwords())
        .map_err(|e| ApiError::internal(&e))?;
    let created = crate::store::PostgresInstance {
        id,
        tenant_id: tenant,
        name: name.clone(),
        version: version.clone(),
        grants: if grants == Grants::Explicit {
            "explicit"
        } else {
            "default"
        }
        .to_owned(),
        owner: if owner == Owner::BypassRls {
            "bypass-rls"
        } else {
            "default"
        }
        .to_owned(),
        allow,
        host,
        workload_id: spec.id.clone(),
        node_id: node,
        spec,
        sealed_secrets: sealed,
        created_by: Some(authed.actor.user.id),
        created_at: crate::clock::now(),
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "postgres.create",
        format!("postgres:{}", created.workload_id),
    )
    .after(serde_json::json!({
        "name": created.name,
        "version": created.version,
        "grants": created.grants,
        "owner": created.owner,
        "allow": created.allow,
        "host": created.host,
        "node": node,
    }));
    state
        .databases
        .create_postgres_instance(&created, entry)
        .await
        .map_err(|e| match e {
            crate::store::StoreError::Conflict => ApiError::new(
                StatusCode::CONFLICT,
                "conflict",
                "the tenant has a PostgreSQL database of this name",
            ),
            e => e.into(),
        })?;
    state.runner_hub.notify();
    let view = views(
        &state,
        tenant,
        vec![crate::postgres::standalone_instance(&created)],
    )
    .await?
    .pop()
    .ok_or_else(ApiError::not_found)?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// Changes the networks allowed to reach a standalone database.
#[utoipa::path(patch, path = "/api/v1/tenants/{tenant}/postgres/{instance}", tag = "databases",
    request_body = PostgresUpdateInput,
    params(("tenant" = Uuid, Path), ("instance" = String, Path)),
    responses((status = 200, body = PostgresInstanceView)))]
pub async fn update(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
    Json(input): Json<PostgresUpdateInput>,
) -> ApiResult<Json<PostgresInstanceView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let mut found = standalone(&state, tenant, &id).await?;
    let before = found.allow.clone();
    found.allow = networks(&input.allow)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "postgres.update",
        format!("postgres:{id}"),
    )
    .before(serde_json::json!({ "allow": before }))
    .after(serde_json::json!({ "allow": found.allow }));
    state
        .databases
        .update_postgres_instance(&found, entry)
        .await?;
    state.runner_hub.notify();
    let view = views(
        &state,
        tenant,
        vec![crate::postgres::standalone_instance(&found)],
    )
    .await?
    .pop()
    .ok_or_else(ApiError::not_found)?;
    Ok(Json(view))
}

/// Removes a standalone database: its runner stops it. The body confirms with its name. Backups
/// stay for their seven days; the data volume stays on the runner.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/postgres/{instance}", tag = "databases",
    request_body = PostgresDeleteInput,
    params(("tenant" = Uuid, Path), ("instance" = String, Path)),
    responses((status = 204)))]
pub async fn remove(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
    Json(input): Json<PostgresDeleteInput>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let found = standalone(&state, tenant, &id).await?;
    if input.confirm.trim() != found.name {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "confirmation_required",
            "confirm with the database's name",
        ));
    }
    let entry = audit(
        &authed,
        org,
        tenant,
        "postgres.delete",
        format!("postgres:{id}"),
    )
    .before(serde_json::json!({ "name": found.name, "host": found.host }));
    state
        .databases
        .delete_postgres_instance(tenant, found.id, entry)
        .await?;
    state.runner_hub.notify();
    Ok(StatusCode::NO_CONTENT)
}

/// The host, roles and passwords of a standalone database, with `sslmode=verify-full` URLs.
/// Audited; needs `config:deploy`.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/postgres/{instance}/connection",
    tag = "databases", params(("tenant" = Uuid, Path), ("instance" = String, Path)),
    responses((status = 200, body = PostgresConnectionView)))]
pub async fn connection(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
) -> ApiResult<Json<PostgresConnectionView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let found = standalone(&state, tenant, &id).await?;
    let vault = state.vault.as_deref().ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "not_configured",
            "the vault is not configured",
        )
    })?;
    let passwords =
        crate::postgres::open_passwords(vault, &found).map_err(|e| ApiError::internal(&e))?;
    let port = state
        .hosting_config
        .as_ref()
        .map_or(5432, |h| h.postgres_port);
    let (database, owner_user, user) = opngw_core::manifest::postgres_names(&found.name);
    let password = |v: &str| passwords.get(v).cloned().unwrap_or_default();
    let (owner_password, app_password) =
        (password("PG_OWNER_PASSWORD"), password("PG_APP_PASSWORD"));
    let url = |role: &str, secret: &str| {
        found.host.as_ref().map(|host| {
            format!("postgres://{role}:{secret}@{host}:{port}/{database}?sslmode=verify-full")
        })
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "postgres.connection.reveal",
        format!("postgres:{id}"),
    );
    state.store.record_audit(entry).await?;
    Ok(Json(PostgresConnectionView {
        owner_url: url(&owner_user, &owner_password),
        url: url(&user, &app_password),
        host: found.host.clone(),
        port,
        database,
        owner_user,
        owner_password,
        user,
        password: app_password,
    }))
}

/// Restores a standalone database to a point in time (ADR-0070): the runner stops it, rebuilds
/// its data from the backups and starts it again. Every change after that time is lost.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/postgres/{instance}/restore",
    tag = "databases", request_body = PostgresRestoreInput,
    params(("tenant" = Uuid, Path), ("instance" = String, Path)),
    responses((status = 202, body = PostgresInstanceView)))]
pub async fn restore(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
    Json(input): Json<PostgresRestoreInput>,
) -> ApiResult<(StatusCode, Json<PostgresInstanceView>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let mut found = standalone(&state, tenant, &id).await?;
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
    let at_ms = u64::try_from(at.unix_timestamp_nanos() / 1_000_000).unwrap_or(0);
    found.spec.postgres_restore = Some(opngw_core::workload::PostgresRestore {
        id: Uuid::new_v4().to_string(),
        at_ms,
    });
    let entry = audit(
        &authed,
        org,
        tenant,
        "postgres.restore",
        format!("postgres:{id}"),
    )
    .after(serde_json::json!({ "at": crate::clock::format(at) }));
    state
        .databases
        .update_postgres_instance(&found, entry)
        .await?;
    state.runner_hub.notify();
    let view = views(
        &state,
        tenant,
        vec![crate::postgres::standalone_instance(&found)],
    )
    .await?
    .pop()
    .ok_or_else(ApiError::not_found)?;
    Ok((StatusCode::ACCEPTED, Json(view)))
}
