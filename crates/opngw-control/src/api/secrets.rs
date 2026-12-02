//! Platform-only management of write-only secrets.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::domain::{Permission, Scope};
use crate::secrets::{self, PlatformSecret};

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretInput {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Plaintext is accepted only on create/replace and never returned by the API.
    pub value: String,
}

impl std::fmt::Debug for SecretInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SecretInput")
            .field("name", &self.name)
            .field("description", &self.description)
            .field("value", &"[redacted]")
            .finish()
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretValueInput {
    pub value: String,
}

impl std::fmt::Debug for SecretValueInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SecretValueInput")
            .field("value", &"[redacted]")
            .finish()
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SecretView {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub has_value: bool,
    pub created_at: String,
    pub updated_at: String,
}

fn view(secret: PlatformSecret) -> SecretView {
    SecretView {
        id: secret.id,
        name: secret.name,
        description: secret.description,
        has_value: !secret.sealed_value.is_empty(),
        created_at: crate::clock::format(secret.created_at),
        updated_at: crate::clock::format(secret.updated_at),
    }
}

fn validate(input: &SecretInput) -> ApiResult<()> {
    if input.name.trim().is_empty() || input.name.len() > 100 {
        return Err(ApiError::bad_request(
            "secret name must be 1–100 characters",
        ));
    }
    if input.description.len() > 500 {
        return Err(ApiError::bad_request(
            "description must be at most 500 characters",
        ));
    }
    validate_value(&input.value)
}

fn validate_value(value: &str) -> ApiResult<()> {
    if value.is_empty() || value.len() > 65_536 {
        return Err(ApiError::bad_request("secret value must be 1–65536 bytes"));
    }
    Ok(())
}

/// Lists secret metadata only. The API has no operation that reads a secret value.
#[utoipa::path(get, path = "/api/v1/platform/secrets", tag = "platform",
    responses((status = 200, body = Vec<SecretView>)))]
pub async fn list(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<Vec<SecretView>>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let items = state.secrets.platform_secrets().await?;
    Ok(Json(items.into_iter().map(view).collect()))
}

/// Creates a secret. Its value is returned nowhere, including on the successful response.
#[utoipa::path(post, path = "/api/v1/platform/secrets", tag = "platform",
    request_body = SecretInput, responses((status = 201, body = SecretView)))]
pub async fn create(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<SecretInput>,
) -> ApiResult<(StatusCode, Json<SecretView>)> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    validate(&input)?;
    let vault = state.vault.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "vault",
            "configure the PKI vault before adding secrets",
        )
    })?;
    let id = Uuid::now_v7();
    let sealed_value = secrets::seal(vault, id, input.value.as_bytes()).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "vault",
            "cannot seal secret value",
        )
    })?;
    let now = crate::clock::now();
    let secret = PlatformSecret {
        id,
        name: input.name.trim().to_owned(),
        description: input.description.trim().to_owned(),
        sealed_value,
        created_at: now,
        updated_at: now,
    };
    let audit = AuditEntry::new(
        Some(authed.actor.user.id),
        "platform_secret.create",
        format!("platform_secret:{id}"),
    )
    .after(serde_json::json!({ "name": secret.name }));
    state.secrets.create_platform_secret(&secret, audit).await?;
    Ok((StatusCode::CREATED, Json(view(secret))))
}

/// Replaces the value of a secret without returning the new value.
#[utoipa::path(put, path = "/api/v1/platform/secrets/{id}", tag = "platform",
    params(("id" = Uuid, Path)), request_body = SecretValueInput, responses((status = 204)))]
pub async fn replace(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<Uuid>,
    Json(input): Json<SecretValueInput>,
) -> ApiResult<StatusCode> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    validate_value(&input.value)?;
    let vault = state.vault.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "vault",
            "configure the PKI vault before replacing secrets",
        )
    })?;
    let sealed_value = secrets::seal(vault, id, input.value.as_bytes()).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "vault",
            "cannot seal secret value",
        )
    })?;
    let audit = AuditEntry::new(
        Some(authed.actor.user.id),
        "platform_secret.replace",
        format!("platform_secret:{id}"),
    );
    state
        .secrets
        .replace_platform_secret(id, &sealed_value, crate::clock::now(), audit)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Deletes a secret.
#[utoipa::path(delete, path = "/api/v1/platform/secrets/{id}", tag = "platform",
    params(("id" = Uuid, Path)), responses((status = 204)))]
pub async fn delete(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let audit = AuditEntry::new(
        Some(authed.actor.user.id),
        "platform_secret.delete",
        format!("platform_secret:{id}"),
    );
    state.secrets.delete_platform_secret(id, audit).await?;
    Ok(StatusCode::NO_CONTENT)
}
