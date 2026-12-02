//! Export and import of a complete tenant (ADR-0071). Both need an owner or admin of the
//! organization: an export holds every secret and person of the tenant.

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use http_body_util::BodyExt as _;
use serde::Deserialize;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::tenant_scope;
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::domain::{Permission, Scope};
use crate::tenant_archive::Cost;
use crate::transfer::{MIN_PASSPHRASE, Manifest, TransferError};

/// Largest archive accepted for an import.
const MAX_ARCHIVE: u64 = 64 * 1024 * 1024 * 1024;
/// One export or import at a time: both use much memory, CPU and disk. Another one waits a
/// minute for its turn before it is refused.
static TRANSFERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

async fn turn() -> ApiResult<tokio::sync::SemaphorePermit<'static>> {
    tokio::time::timeout(std::time::Duration::from_mins(1), TRANSFERS.acquire())
        .await
        .map_err(|_| busy())?
        .map_err(|_| busy())
}

fn busy() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "busy",
        "another tenant export or import is running; try again shortly",
    )
}
/// Header that carries the passphrase of an import, percent-encoded UTF-8 (a header value cannot
/// carry every character; `%` itself is `%25`). Not `x-opngw-…`: gateways drop client headers of
/// that prefix, so the API behind one would never see it.
const PASSPHRASE_HEADER: &str = "x-transfer-passphrase";
/// The former name, still accepted where no gateway is in between.
const LEGACY_PASSPHRASE_HEADER: &str = "x-opngw-passphrase";

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route("/tenants/{tenant}/export", post(export))
        .route("/organizations/{org}/tenants/import", post(import))
}

/// The passphrase that encrypts an export.
#[derive(Deserialize, ToSchema)]
#[schema(as = TenantExportInput)]
#[serde(deny_unknown_fields)]
pub struct ExportInput {
    /// At least 12 characters; needed again for the import.
    pub passphrase: String,
}

impl std::fmt::Debug for ExportInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportInput").finish_non_exhaustive()
    }
}

fn check_passphrase(passphrase: &str) -> ApiResult<()> {
    if passphrase.chars().count() < MIN_PASSPHRASE || passphrase.len() > 1024 {
        return Err(ApiError::bad_request(
            "the passphrase has at least 12 characters",
        ));
    }
    Ok(())
}

fn transfer_error(error: TransferError) -> ApiError {
    match error {
        TransferError::Archive(e) => ApiError::bad_request(e.to_string()),
        TransferError::Invalid(message) => {
            ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid_archive", message)
        }
        TransferError::Internal(message) => ApiError::internal(&message),
    }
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
    Ok(TempFile(
        state
            .transfer_dir
            .join(format!("{kind}-{}", Uuid::new_v4().simple())),
    ))
}

/// Exports the tenant: an archive encrypted with the passphrase (`application/octet-stream`).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/export", tag = "organizations",
    request_body = ExportInput, params(("tenant" = Uuid, Path)),
    responses((status = 200, description = "the archive", content_type = "application/octet-stream")))]
pub async fn export(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<ExportInput>,
) -> ApiResult<Response> {
    let (org, _) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::OrgManage, Scope::Org(org))?;
    check_passphrase(&input.passphrase)?;
    let _permit = turn().await?;
    let file = temp_file(&state, "export").await?;
    let manifest =
        crate::transfer::export(&state, tenant, &input.passphrase, &file.0, Cost::default())
            .await
            .map_err(transfer_error)?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "tenant.export",
        format!("tenant:{tenant}"),
    )
    .org(org)
    .tenant(tenant)
    .after(serde_json::json!({ "tables": manifest.tables, "data": manifest.data }));
    state.store.record_audit(entry).await?;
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
    let filename = format!(
        "{}-{}.opngw-tenant",
        manifest.slug,
        manifest.exported_at.get(..10).unwrap_or_default()
    );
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

/// Another name or slug for the imported tenant.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[serde(default)]
pub struct ImportQuery {
    pub name: Option<String>,
    pub slug: Option<String>,
}

/// Imports an archive into the organization; the passphrase is in `X-Opngw-Passphrase`, the body
/// is the archive. The tenant keeps its id, so it must not exist here.
#[utoipa::path(post, path = "/api/v1/organizations/{org}/tenants/import", tag = "organizations",
    params(("org" = Uuid, Path), ImportQuery),
    responses((status = 201, description = "the imported tenant")))]
pub async fn import(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
    Query(query): Query<ImportQuery>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    super::organizations::visible_org(&state, &authed, org).await?;
    authed.require(Permission::OrgManage, Scope::Org(org))?;
    let passphrase = headers
        .get(PASSPHRASE_HEADER)
        .or_else(|| headers.get(LEGACY_PASSPHRASE_HEADER))
        .and_then(|v| v.to_str().ok())
        .and_then(|v| percent_encoding::percent_decode_str(v).decode_utf8().ok())
        .unwrap_or_default()
        .into_owned();
    check_passphrase(&passphrase)?;
    let _permit = turn().await?;
    let name = query
        .name
        .map(|n| super::organizations::name(&n))
        .transpose()?;
    let slug = query
        .slug
        .map(|s| super::organizations::slug(&s))
        .transpose()?;
    let file = temp_file(&state, "import").await?;
    {
        let mut out = tokio::fs::File::create(&file.0)
            .await
            .map_err(|e| ApiError::internal(&e))?;
        let mut body = body;
        let mut written = 0u64;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| ApiError::bad_request("the upload was interrupted"))?;
            if let Some(data) = frame.data_ref() {
                written += data.len() as u64;
                if written > MAX_ARCHIVE {
                    return Err(ApiError::new(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "too_large",
                        "the archive is too large",
                    ));
                }
                out.write_all(data)
                    .await
                    .map_err(|e| ApiError::internal(&e))?;
            }
        }
        out.sync_all().await.map_err(|e| ApiError::internal(&e))?;
    }
    let manifest: Manifest = crate::transfer::import(
        &state,
        &file.0,
        &passphrase,
        org,
        authed.actor.user.id,
        (name, slug),
    )
    .await
    .map_err(transfer_error)?;
    // The tenant's deployed routes, buckets and databases go live.
    super::config::republish(&state, None).await?;
    state.storage_hub.notify();
    state.database_hub.notify();
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "id": manifest.tenant,
            "name": manifest.name,
            "slug": manifest.slug,
            "exported_at": manifest.exported_at,
            "tables": manifest.tables,
            "data": manifest.data,
        })),
    ))
}
