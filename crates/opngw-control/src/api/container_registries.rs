//! External container registries of a tenant (M18, ADR-0167): builds push to them
//! (`build.registry` in the manifest) and runners pull their images with the same login. The
//! password is write-only: it is set, replaced or deleted, never returned.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::domain::Permission;
use crate::store::ContainerRegistry;

/// Largest password (a token) accepted.
const MAX_PASSWORD: usize = 4096;

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/container-registries",
            get(list).post(create),
        )
        .route(
            "/tenants/{tenant}/container-registries/{id}",
            put(update).delete(delete),
        )
}

/// An external registry; the password is never shown.
#[derive(Debug, Serialize, ToSchema)]
pub struct ContainerRegistryView {
    pub id: Uuid,
    /// Name the manifest uses in `build.registry`.
    pub name: String,
    /// Host (and port), e.g. `ghcr.io`.
    pub host: String,
    pub username: String,
    pub created_at: String,
    pub updated_at: String,
}

impl From<&ContainerRegistry> for ContainerRegistryView {
    fn from(r: &ContainerRegistry) -> Self {
        Self {
            id: r.id,
            name: r.name.clone(),
            host: r.host.clone(),
            username: r.username.clone(),
            created_at: crate::clock::format(r.created_at),
            updated_at: crate::clock::format(r.updated_at),
        }
    }
}

/// A new registry.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateContainerRegistry {
    pub name: String,
    pub host: String,
    pub username: String,
    /// Password or access token; write-only.
    pub password: String,
}

/// Replaces host, login and password of a registry.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateContainerRegistry {
    pub host: String,
    pub username: String,
    /// Password or access token; write-only.
    pub password: String,
}

fn valid_name(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

/// A registry host: a DNS name or address with an optional port, without scheme or path.
#[must_use]
pub fn valid_host(host: &str) -> bool {
    let (name, port) = host.rsplit_once(':').unwrap_or((host, ""));
    (1..=253).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        && !name.starts_with(['.', '-'])
        && !name.ends_with(['.', '-'])
        && (port.is_empty() && !host.ends_with(':') || port.parse::<u16>().is_ok_and(|p| p > 0))
}

fn check(host: &str, username: &str, password: &str) -> ApiResult<()> {
    if !valid_host(host) {
        return Err(ApiError::bad_request(
            "host: a registry host such as ghcr.io or registry.example.com:5000, lowercase, \
             without scheme or path",
        ));
    }
    if username.is_empty() || username.len() > 256 || username.chars().any(char::is_control) {
        return Err(ApiError::bad_request("username: 1 to 256 characters"));
    }
    if password.is_empty() || password.len() > MAX_PASSWORD || password.contains(['\n', '\r']) {
        return Err(ApiError::bad_request(
            "password: 1 to 4096 bytes on one line",
        ));
    }
    Ok(())
}

fn seal(state: &AppStateRef, id: Uuid, password: &str) -> ApiResult<Vec<u8>> {
    let vault = state
        .vault
        .as_ref()
        .ok_or_else(|| ApiError::unavailable("the vault is not configured"))?;
    crate::hosting::seal_registry_password(vault, id, password).map_err(|e| ApiError::internal(&e))
}

/// The tenant's external container registries.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/container-registries",
    tag = "applications", params(("tenant" = Uuid, Path)),
    responses((status = 200, body = [ContainerRegistryView])))]
pub async fn list(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Vec<ContainerRegistryView>>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
    let registries = state.hosting.container_registries(tenant).await?;
    Ok(Json(registries.iter().map(Into::into).collect()))
}

/// Adds an external container registry.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/container-registries",
    tag = "applications", request_body = CreateContainerRegistry, params(("tenant" = Uuid, Path)),
    responses((status = 201, body = ContainerRegistryView), (status = 409)))]
pub async fn create(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<CreateContainerRegistry>,
) -> ApiResult<(StatusCode, Json<ContainerRegistryView>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    if !valid_name(&input.name) {
        return Err(ApiError::bad_request(
            "name: lowercase letters, digits and -, at most 63",
        ));
    }
    check(&input.host, &input.username, &input.password)?;
    let id = Uuid::now_v7();
    let now = crate::clock::now();
    let registry = ContainerRegistry {
        id,
        tenant_id: tenant,
        name: input.name,
        host: input.host,
        username: input.username,
        sealed_password: seal(&state, id, &input.password)?,
        created_at: now,
        updated_at: now,
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "registry.create",
        format!("container-registry:{id}"),
    )
    .after(serde_json::json!({
        "name": registry.name, "host": registry.host, "username": registry.username,
    }));
    state
        .hosting
        .create_container_registry(&registry, entry)
        .await
        .map_err(|e| match e {
            crate::store::StoreError::Conflict => ApiError::new(
                StatusCode::CONFLICT,
                "conflict",
                "the tenant has a registry with this name or host",
            ),
            other => other.into(),
        })?;
    Ok((StatusCode::CREATED, Json((&registry).into())))
}

/// Replaces host, login and password of an external container registry.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/container-registries/{id}",
    tag = "applications", request_body = UpdateContainerRegistry,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = ContainerRegistryView), (status = 404)))]
pub async fn update(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<UpdateContainerRegistry>,
) -> ApiResult<Json<ContainerRegistryView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    check(&input.host, &input.username, &input.password)?;
    let mut registry = state
        .hosting
        .container_registry(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let before = serde_json::json!({ "host": registry.host, "username": registry.username });
    registry.host = input.host;
    registry.username = input.username;
    registry.sealed_password = seal(&state, id, &input.password)?;
    registry.updated_at = crate::clock::now();
    let entry = audit(
        &authed,
        org,
        tenant,
        "registry.update",
        format!("container-registry:{id}"),
    )
    .before(before)
    .after(serde_json::json!({
        "name": registry.name, "host": registry.host, "username": registry.username,
        "password": "replaced",
    }));
    let updated = state
        .hosting
        .update_container_registry(&registry, entry)
        .await
        .map_err(|e| match e {
            crate::store::StoreError::Conflict => ApiError::new(
                StatusCode::CONFLICT,
                "conflict",
                "the tenant has a registry with this host",
            ),
            other => other.into(),
        })?;
    if !updated {
        return Err(ApiError::not_found());
    }
    Ok(Json((&registry).into()))
}

/// Deletes an external container registry; deployments that name it fail to build or pull.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/container-registries/{id}",
    tag = "applications", params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 204), (status = 404)))]
pub async fn delete(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let registry = state
        .hosting
        .container_registry(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "registry.delete",
        format!("container-registry:{id}"),
    )
    .before(serde_json::json!({
        "name": registry.name, "host": registry.host, "username": registry.username,
    }));
    if !state
        .hosting
        .delete_container_registry(tenant, id, entry)
        .await?
    {
        return Err(ApiError::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_and_names_are_checked() {
        for host in [
            "ghcr.io",
            "registry.example.com:5000",
            "localhost:5000",
            "10.0.0.5",
        ] {
            assert!(valid_host(host), "{host}");
        }
        for host in [
            "https://ghcr.io",
            "ghcr.io/acme",
            "GHCR.io",
            "ghcr.io:",
            "ghcr.io:0",
            "",
            "-x.io",
            "a b",
        ] {
            assert!(!valid_host(host), "{host}");
        }
        assert!(valid_name("ghcr-acme"));
        assert!(!valid_name("Ghcr") && !valid_name("-a") && !valid_name(""));
    }
}
