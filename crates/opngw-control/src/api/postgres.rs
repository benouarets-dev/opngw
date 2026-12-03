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
        .route("/tenants/{tenant}/postgres", get(list))
        .route("/tenants/{tenant}/postgres/{instance}", get(read))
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

/// A managed PostgreSQL instance.
#[derive(Debug, Serialize, ToSchema)]
pub struct PostgresInstanceView {
    /// Instance id (its workload id); stable per application, environment and resource.
    pub id: String,
    pub application: PostgresApplicationRef,
    pub environment: String,
    /// Resource name in the manifest; an import needs it as confirmation.
    pub resource: String,
    /// Major version.
    pub version: String,
    pub database: String,
    /// The owner role (migrations) and the application role.
    pub owner_user: String,
    pub user: String,
    /// `default` or `explicit` (ADR-0068).
    pub grants: &'static str,
    /// Whether the environment has a live deployment (only then exports and imports run).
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
    // Container states of replica 0 by workload, per application.
    let mut containers: BTreeMap<Uuid, BTreeMap<String, String>> = BTreeMap::new();
    let mut out = Vec::new();
    for instance in instances {
        if let std::collections::btree_map::Entry::Vacant(entry) =
            containers.entry(instance.application_id)
        {
            let states = state
                .runners
                .application_containers(instance.application_id)
                .await?
                .into_iter()
                .filter(|c| c.replica == 0)
                .map(|c| (c.workload_id, c.state))
                .collect();
            entry.insert(states);
        }
        let deployed = state
            .hosting
            .live_app_deployment(instance.application_id, &instance.environment)
            .await?
            .is_some();
        let backups =
            crate::postgres::instance_backups(bucket.as_ref(), &instance.workload_id).await;
        let (owner_user, user) = instance.roles();
        out.push(PostgresInstanceView {
            deployed,
            state: containers
                .get(&instance.application_id)
                .and_then(|c| c.get(&instance.workload_id))
                .cloned(),
            last_export: latest
                .remove(&(instance.workload_id.clone(), "export".to_owned()))
                .map(job_view),
            last_import: latest
                .remove(&(instance.workload_id.clone(), "import".to_owned()))
                .map(job_view),
            id: instance.workload_id,
            application: PostgresApplicationRef {
                id: instance.application_id,
                name: instance.application,
            },
            environment: instance.environment,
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

/// The tenant's instance of this id.
async fn instance(state: &AppStateRef, tenant: Uuid, id: &str) -> ApiResult<Instance> {
    crate::postgres::tenant_instances(state, tenant)
        .await?
        .into_iter()
        .find(|i| i.workload_id == id)
        .ok_or_else(ApiError::not_found)
}

/// The managed PostgreSQL instances of the tenant's applications: one per environment and
/// PostgreSQL resource. `q` matches the application, environment or resource name.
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
            needle.is_empty()
                || [&i.application, &i.environment, &i.resource]
                    .iter()
                    .any(|n| n.to_lowercase().contains(&needle))
        })
        .collect();
    all.sort_by(|a, b| {
        (&a.application, &a.environment, &a.resource).cmp(&(
            &b.application,
            &b.environment,
            &b.resource,
        ))
    });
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
    if state
        .hosting
        .live_app_deployment(instance.application_id, &instance.environment)
        .await?
        .is_none()
    {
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
        application: Some((
            instance.application_id,
            instance.environment.clone(),
            instance.resource.clone(),
        )),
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
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.postgres.export",
        format!("application:{}", found.application_id),
    )
    .after(serde_json::json!({
        "environment": found.environment,
        "resource": found.resource,
        "job": job.id,
    }));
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
        None => job.workload_id.clone(),
    };
    let filename = format!(
        "{name}-{}.dump",
        compact(job.finished_at.unwrap_or(job.created_at))
    );
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.postgres.export.download",
        job.application.as_ref().map_or_else(
            || format!("postgres:{id}"),
            |(a, ..)| format!("application:{a}"),
        ),
    )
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
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.postgres.import",
        format!("application:{}", found.application_id),
    )
    .after(serde_json::json!({
        "environment": found.environment,
        "resource": found.resource,
        "job": job.id,
        "format": format,
        "bytes": written,
        "file_name": job.file_name,
    }));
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
