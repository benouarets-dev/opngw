//! The organizations' registry in the console (ADR-0077): repositories, tags and deletion, device
//! logins of the command line tool, and the own registry logins.

use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::realms::PageQuery;
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::domain::{Organization, RegistryRights};
use crate::registry::{DeviceStatus, Registry, UpstreamError};

/// Whether the installation has a registry.
#[derive(Debug, Serialize, ToSchema)]
pub struct RegistryInfo {
    /// Host for `docker login`, e.g. `registry.example.com`; `null` without a registry.
    pub host: Option<String>,
}

/// A repository of an organization.
#[derive(Debug, Serialize, ToSchema)]
pub struct RepositoryView {
    /// Name in the registry, `<org-slug>/<path>`.
    pub name: String,
    /// Path below the organization, e.g. `shop/api`.
    pub path: String,
    /// Image reference without tag, e.g. `registry.example.com/acme/shop/api`.
    pub image: String,
}

/// A page of repositories.
#[derive(Debug, Serialize, ToSchema)]
pub struct RepositoryPage {
    /// Repositories, by path.
    pub repositories: Vec<RepositoryView>,
    /// How many match in all.
    pub total: i64,
    /// The caller may push to the organization's repositories.
    pub can_push: bool,
    /// The caller may delete manifests.
    pub can_delete: bool,
}

/// A page of tags of one repository.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(default)]
pub struct TagQuery {
    /// Repository path below the organization, e.g. `shop/api`.
    pub repository: String,
    /// Part of the tag.
    pub q: String,
    /// Entries to skip.
    pub offset: i64,
    /// At most this many (default 50, at most 100).
    pub limit: Option<i64>,
}

/// A tag and the manifest it points to.
#[derive(Debug, Serialize, ToSchema)]
pub struct TagView {
    /// Tag.
    pub tag: String,
    /// `sha256:…` of the manifest (delete by it).
    pub digest: Option<String>,
    /// Media type: image or image index (multi-platform).
    pub media_type: Option<String>,
    /// Bytes of an image (manifest, configuration, layers); for an index the manifests it lists.
    pub size: Option<u64>,
    /// Creation time from the image configuration (RFC 3339), if it has one.
    pub created: Option<String>,
    /// Platforms of an index, e.g. `linux/amd64`.
    pub platforms: Vec<String>,
}

/// A page of tags.
#[derive(Debug, Serialize, ToSchema)]
pub struct TagPage {
    /// Tags, sorted.
    pub tags: Vec<TagView>,
    /// How many match in all.
    pub total: i64,
}

/// A manifest to delete.
#[derive(Debug, Deserialize, IntoParams)]
pub struct ManifestQuery {
    /// Repository path below the organization.
    pub repository: String,
    /// `sha256:…`.
    pub digest: String,
}

/// A device login waiting for a decision.
#[derive(Debug, Serialize, ToSchema)]
pub struct DeviceView {
    /// `ABCD-EFGH`.
    pub user_code: String,
    /// The asking client, e.g. `opngw cli`.
    pub client: String,
    /// Start (RFC 3339).
    pub created_at: String,
    /// End of the request (RFC 3339).
    pub expires_at: String,
    /// `pending`, `approved` or `denied`.
    pub status: DeviceStatus,
}

/// A login at the registry (a refresh token the docker CLI keeps).
#[derive(Debug, Serialize, ToSchema)]
pub struct RegistryLoginView {
    /// Id.
    pub id: Uuid,
    /// Client, e.g. `docker` or `opngw cli`.
    pub label: String,
    /// The management token it was made with (its limits apply); `null` for device logins.
    pub management_token_id: Option<Uuid>,
    /// Creation (RFC 3339).
    pub created_at: String,
    /// Last use (RFC 3339).
    pub last_used_at: Option<String>,
    /// Expiry (RFC 3339); every use moves it 90 days ahead.
    pub expires_at: String,
}

/// Registry routes of the tenant console.
pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route("/registry", get(info))
        .route(
            "/organizations/{org}/registry/repositories",
            get(repositories),
        )
        .route("/organizations/{org}/registry/tags", get(tags))
        .route(
            "/organizations/{org}/registry/manifests",
            delete(delete_manifest),
        )
        .route("/registry/device/{code}", get(device))
        .route("/registry/device/{code}/approve", post(approve))
        .route("/registry/device/{code}/deny", post(deny))
        .route("/me/registry-logins", get(logins))
        .route("/me/registry-logins/{id}", delete(revoke_login))
}

fn configured(state: &AppStateRef) -> ApiResult<&Arc<Registry>> {
    state
        .registry
        .as_ref()
        .ok_or_else(|| ApiError::unavailable("the installation has no registry"))
}

/// The organization and the caller's rights; 404 for those who may not pull.
async fn organization(
    state: &AppStateRef,
    authed: &Authed,
    org: Uuid,
) -> ApiResult<(Organization, RegistryRights)> {
    let rights = authed.actor.registry_rights(org);
    if !rights.pull {
        return Err(ApiError::not_found());
    }
    let org = state
        .store
        .organization(org)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok((org, rights))
}

fn upstream(err: UpstreamError) -> ApiError {
    match err {
        UpstreamError::NotFound => ApiError::not_found(),
        UpstreamError::Failed(e) => {
            tracing::warn!(error = %e, "internal registry");
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "registry_unavailable",
                "the registry is not available",
            )
        }
    }
}

fn repository(path: &str) -> ApiResult<&str> {
    crate::registry::valid_path(path)
        .then_some(path)
        .ok_or_else(|| ApiError::bad_request("repository must be a path such as shop/api"))
}

/// The registry's host, or `null` if the installation has none.
#[utoipa::path(get, path = "/api/v1/registry", tag = "registry",
    responses((status = 200, body = RegistryInfo)))]
pub async fn info(State(state): State<AppStateRef>, _authed: Authed) -> Json<RegistryInfo> {
    Json(RegistryInfo {
        host: state.registry.as_ref().map(|r| r.public_host.clone()),
    })
}

/// Repositories of an organization (everyone who sees it).
#[utoipa::path(get, path = "/api/v1/organizations/{org}/registry/repositories", tag = "registry",
    params(("org" = Uuid, Path), PageQuery),
    responses((status = 200, body = RepositoryPage), (status = 404, body = super::ErrorBody),
        (status = 503, body = super::ErrorBody)))]
pub async fn repositories(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<RepositoryPage>> {
    let registry = configured(&state)?;
    let (org, rights) = organization(&state, &authed, org).await?;
    let q = query.q.trim().to_lowercase();
    let paths: Vec<String> = registry
        .repositories(org.id)
        .await
        .map_err(upstream)?
        .into_iter()
        .filter(|p| p.contains(&q))
        .collect();
    let (offset, limit) = query.range();
    let total = i64::try_from(paths.len()).unwrap_or(i64::MAX);
    let repositories = paths
        .into_iter()
        .skip(usize::try_from(offset).unwrap_or(usize::MAX))
        .take(usize::try_from(limit).unwrap_or(0))
        .map(|path| {
            let name = format!("{}/{path}", org.slug);
            RepositoryView {
                image: format!("{}/{name}", registry.public_host),
                name,
                path,
            }
        })
        .collect();
    Ok(Json(RepositoryPage {
        repositories,
        total,
        can_push: rights.push,
        can_delete: rights.delete,
    }))
}

/// Tags of a repository with digest, size and creation time.
#[utoipa::path(get, path = "/api/v1/organizations/{org}/registry/tags", tag = "registry",
    params(("org" = Uuid, Path), TagQuery),
    responses((status = 200, body = TagPage), (status = 404, body = super::ErrorBody)))]
pub async fn tags(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
    Query(query): Query<TagQuery>,
) -> ApiResult<Json<TagPage>> {
    let registry = configured(&state)?;
    let (org, _) = organization(&state, &authed, org).await?;
    let path = repository(&query.repository)?.to_owned();
    let q = query.q.trim();
    let all: Vec<String> = registry
        .tags(org.id, &path)
        .await
        .map_err(upstream)?
        .into_iter()
        .filter(|t| t.contains(q))
        .collect();
    let total = i64::try_from(all.len()).unwrap_or(i64::MAX);
    let offset = usize::try_from(query.offset.max(0)).unwrap_or(usize::MAX);
    let limit = usize::try_from(query.limit.unwrap_or(50).clamp(1, 100)).unwrap_or(50);
    let mut reads = tokio::task::JoinSet::new();
    for (index, tag) in all.into_iter().skip(offset).take(limit).enumerate() {
        let registry = Arc::clone(registry);
        let path = path.clone();
        reads.spawn(async move {
            let manifest = registry.manifest(org.id, &path, &tag).await;
            (index, tag, manifest)
        });
    }
    let mut tags = Vec::new();
    while let Some(read) = reads.join_next().await {
        let (index, tag, manifest) = read.map_err(|e| ApiError::internal(&e))?;
        let view = match manifest {
            Ok(m) => TagView {
                tag,
                digest: Some(m.digest),
                media_type: m.media_type,
                size: m.size,
                created: m.created,
                platforms: m.platforms,
            },
            // Deleted between listing and reading: shown without details.
            Err(UpstreamError::NotFound) => TagView {
                tag,
                digest: None,
                media_type: None,
                size: None,
                created: None,
                platforms: Vec::new(),
            },
            Err(e) => return Err(upstream(e)),
        };
        tags.push((index, view));
    }
    tags.sort_by_key(|(index, _)| *index);
    Ok(Json(TagPage {
        tags: tags.into_iter().map(|(_, view)| view).collect(),
        total,
    }))
}

/// Deletes a manifest and every tag pointing to it (organization owners and admins). The
/// storage is freed by the registry's garbage collection.
#[utoipa::path(delete, path = "/api/v1/organizations/{org}/registry/manifests", tag = "registry",
    params(("org" = Uuid, Path), ManifestQuery),
    responses((status = 204), (status = 403, body = super::ErrorBody),
        (status = 404, body = super::ErrorBody)))]
pub async fn delete_manifest(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
    Query(query): Query<ManifestQuery>,
) -> ApiResult<StatusCode> {
    let registry = configured(&state)?;
    let (org, rights) = organization(&state, &authed, org).await?;
    if !rights.delete {
        return Err(ApiError::forbidden());
    }
    let path = repository(&query.repository)?;
    let valid_digest = query.digest.split_once(':').is_some_and(|(alg, hex)| {
        !alg.is_empty()
            && alg
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && hex.len() >= 32
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
    });
    if !valid_digest {
        return Err(ApiError::bad_request("digest must be sha256:<hex>"));
    }
    registry
        .delete_manifest(org.id, path, &query.digest)
        .await
        .map_err(upstream)?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "registry.delete",
        format!("registry:{}/{path}@{}", org.slug, query.digest),
    )
    .org(org.id);
    state.registry_store.record_registry_change(entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A pending device login by its user code (from `opngw registry login`).
#[utoipa::path(get, path = "/api/v1/registry/device/{code}", tag = "registry",
    params(("code" = String, Path, description = "User code, e.g. ABCD-EFGH")),
    responses((status = 200, body = DeviceView), (status = 404, body = super::ErrorBody)))]
pub async fn device(
    State(state): State<AppStateRef>,
    _authed: Authed,
    Path(code): Path<String>,
) -> ApiResult<Json<DeviceView>> {
    let device = configured(&state)?
        .device(&code)
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(DeviceView {
        user_code: device.user_code,
        client: device.client,
        created_at: crate::clock::format(device.created_at),
        expires_at: crate::clock::format(device.expires_at),
        status: device.status,
    }))
}

/// Approves a device login: the device gets a registry login of the signed-in person.
#[utoipa::path(post, path = "/api/v1/registry/device/{code}/approve", tag = "registry",
    params(("code" = String, Path)),
    responses((status = 204), (status = 404, body = super::ErrorBody)))]
pub async fn approve(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(code): Path<String>,
) -> ApiResult<StatusCode> {
    decide(&state, &authed, &code, true)
}

/// Denies a device login.
#[utoipa::path(post, path = "/api/v1/registry/device/{code}/deny", tag = "registry",
    params(("code" = String, Path)),
    responses((status = 204), (status = 404, body = super::ErrorBody)))]
pub async fn deny(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(code): Path<String>,
) -> ApiResult<StatusCode> {
    decide(&state, &authed, &code, false)
}

fn decide(
    state: &AppStateRef,
    authed: &Authed,
    code: &str,
    approve: bool,
) -> ApiResult<StatusCode> {
    // Only a person in a session decides; a management token cannot hand out logins.
    if authed.actor.grant.is_some() {
        return Err(ApiError::forbidden());
    }
    if configured(state)?.decide_device(code, authed.actor.user.id, approve) {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found())
    }
}

/// The own registry logins (unexpired), newest first.
#[utoipa::path(get, path = "/api/v1/me/registry-logins", tag = "account",
    responses((status = 200, body = Vec<RegistryLoginView>)))]
pub async fn logins(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<Vec<RegistryLoginView>>> {
    let now = crate::clock::now();
    let logins = state
        .registry_store
        .registry_logins(authed.actor.user.id)
        .await?
        .into_iter()
        .filter(|l| l.expires_at > now)
        .map(|l| RegistryLoginView {
            id: l.id,
            label: l.label,
            management_token_id: l.management_token_id,
            created_at: crate::clock::format(l.created_at),
            last_used_at: l.last_used_at.map(crate::clock::format),
            expires_at: crate::clock::format(l.expires_at),
        })
        .collect();
    Ok(Json(logins))
}

/// Ends one of the own registry logins; the docker CLI then needs to log in again.
#[utoipa::path(delete, path = "/api/v1/me/registry-logins/{id}", tag = "account",
    params(("id" = Uuid, Path)), responses((status = 204), (status = 404, body = super::ErrorBody)))]
pub async fn revoke_login(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let user = authed.actor.user.id;
    let entry = AuditEntry::new(
        Some(user),
        "registry.logout",
        format!("registry-login:{id}"),
    );
    state
        .registry_store
        .delete_registry_login(user, id, entry)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
