//! Platform-only infrastructure provider configuration.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::domain::{Permission, Scope};
use crate::providers::{ProviderCatalog, ProviderKind, ProviderRecord};

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProviderInput {
    pub name: String,
    pub kind: ProviderKind,
    pub settings: serde_json::Value,
    /// Reference to a write-only platform secret (required for remote cloud/hypervisor providers;
    /// optional for a local Docker Unix socket).
    #[serde(default)]
    pub credentials_secret_id: Option<Uuid>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CatalogInput {
    pub kind: ProviderKind,
    pub settings: serde_json::Value,
    #[serde(default)]
    pub credentials_secret_id: Option<Uuid>,
}

const fn requires_credentials(kind: ProviderKind) -> bool {
    !matches!(kind, ProviderKind::Docker)
}

/// Reads live provider choices without returning credentials or full upstream responses.
#[utoipa::path(post, path = "/api/v1/platform/infrastructure/providers/catalog", tag = "platform",
    request_body = CatalogInput, responses((status = 200, body = ProviderCatalog)))]
pub async fn catalog(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<CatalogInput>,
) -> ApiResult<Json<ProviderCatalog>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    if !input.settings.is_object() || has_secret_setting(&input.settings) {
        return Err(ApiError::bad_request("invalid provider settings"));
    }
    if input.kind == ProviderKind::Docker {
        return Ok(Json(crate::providers::docker::catalog()));
    }
    let Some(secret_id) = input.credentials_secret_id else {
        return Err(ApiError::bad_request(
            "credentials_secret_id is required for this provider",
        ));
    };
    let secret = state
        .secrets
        .platform_secret(secret_id)
        .await?
        .ok_or_else(|| ApiError::bad_request("credentials_secret_id does not exist"))?;
    let vault = state
        .vault
        .as_ref()
        .ok_or_else(|| ApiError::unavailable("platform secret vault is unavailable"))?;
    let now = crate::clock::now();
    let record = ProviderRecord {
        id: Uuid::nil(),
        name: String::new(),
        kind: input.kind,
        settings: input.settings,
        credentials_secret_id: Some(secret.id),
        created_at: now,
        updated_at: now,
    };
    match record.kind {
        ProviderKind::HetznerCloud => {
            crate::providers::hetzner::HetznerCloudProvider::from_record(&record, &secret, vault)
                .map_err(|error| ApiError::bad_request(error.to_string()))?
                .catalog()
                .await
                .map(Json)
                .map_err(|error| ApiError::bad_request(error.to_string()))
        }
        ProviderKind::Proxmox => {
            let client = crate::providers::proxmox::ProxmoxCatalogClient::from_record(
                &record, &secret, vault,
            )
            .map_err(|error| ApiError::bad_request(error.to_string()))?;
            client
                .catalog()
                .await
                .map(Json)
                .map_err(|error| ApiError::bad_request(error.to_string()))
        }
        ProviderKind::Docker => Ok(Json(crate::providers::docker::catalog())),
    }
}

impl std::fmt::Debug for ProviderInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProviderInput")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("settings", &self.settings)
            .field("credentials_secret_id", &self.credentials_secret_id)
            .finish()
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ProviderView {
    pub id: Uuid,
    pub name: String,
    pub kind: ProviderKind,
    pub settings: serde_json::Value,
    pub has_credentials: bool,
    /// Identifier of the write-only secret reference, never its value.
    pub credentials_secret_id: Option<Uuid>,
    pub created_at: String,
    pub updated_at: String,
}

fn view(record: ProviderRecord) -> ProviderView {
    ProviderView {
        id: record.id,
        name: record.name,
        kind: record.kind,
        settings: record.settings,
        has_credentials: record.credentials_secret_id.is_some(),
        credentials_secret_id: record.credentials_secret_id,
        created_at: crate::clock::format(record.created_at),
        updated_at: crate::clock::format(record.updated_at),
    }
}

fn validate_input(input: &ProviderInput) -> ApiResult<String> {
    let name = input.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(ApiError::bad_request(
            "provider name must be 1–100 characters",
        ));
    }
    if has_secret_setting(&input.settings) {
        return Err(ApiError::bad_request(
            "settings must not contain credentials; use the platform secret store",
        ));
    }
    Ok(name.to_owned())
}

/// Lists platform infrastructure providers without exposing secret material.
#[utoipa::path(get, path = "/api/v1/platform/infrastructure/providers", tag = "platform",
    responses((status = 200, body = Vec<ProviderView>)))]
pub async fn list(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<Vec<ProviderView>>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let records = state.infrastructure.infrastructure_providers().await?;
    Ok(Json(records.into_iter().map(view).collect()))
}

/// Creates a provider and links its optional write-only secret reference.
#[utoipa::path(post, path = "/api/v1/platform/infrastructure/providers", tag = "platform",
    request_body = ProviderInput, responses((status = 201, body = ProviderView)))]
pub async fn create(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<ProviderInput>,
) -> ApiResult<(StatusCode, Json<ProviderView>)> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let name = validate_input(&input)?;
    validate_secret_ref(&state, input.kind, input.credentials_secret_id).await?;
    let id = Uuid::now_v7();
    let now = crate::clock::now();
    let provider = ProviderRecord {
        id,
        name,
        kind: input.kind,
        settings: input.settings,
        credentials_secret_id: input.credentials_secret_id,
        created_at: now,
        updated_at: now,
    };
    let audit = AuditEntry::new(
        Some(authed.actor.user.id),
        "infrastructure_provider.create",
        format!("infrastructure_provider:{id}"),
    )
    .after(serde_json::json!({"name": provider.name, "kind": provider.kind}));
    state
        .infrastructure
        .save_infrastructure_provider(&provider, audit)
        .await?;
    Ok((StatusCode::CREATED, Json(view(provider))))
}

/// Updates provider metadata and its optional write-only credential reference.
#[utoipa::path(put, path = "/api/v1/platform/infrastructure/providers/{id}", tag = "platform",
    params(("id" = Uuid, Path)), request_body = ProviderInput, responses((status = 200, body = ProviderView)))]
pub async fn update(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<Uuid>,
    Json(input): Json<ProviderInput>,
) -> ApiResult<Json<ProviderView>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let name = validate_input(&input)?;
    let Some(existing) = state.infrastructure.infrastructure_provider(id).await? else {
        return Err(ApiError::not_found());
    };
    validate_secret_ref(&state, input.kind, input.credentials_secret_id).await?;

    let provider = ProviderRecord {
        id,
        name,
        kind: input.kind,
        settings: input.settings,
        credentials_secret_id: input.credentials_secret_id,
        created_at: existing.created_at,
        updated_at: crate::clock::now(),
    };
    let metadata = |record: &ProviderRecord| {
        serde_json::json!({
            "name": record.name,
            "kind": record.kind,
            "has_credentials": record.credentials_secret_id.is_some(),
        })
    };
    let audit = AuditEntry::new(
        Some(authed.actor.user.id),
        "infrastructure_provider.update",
        format!("infrastructure_provider:{id}"),
    )
    .before(metadata(&existing))
    .after(metadata(&provider));
    state
        .infrastructure
        .save_infrastructure_provider(&provider, audit)
        .await?;
    Ok(Json(view(provider)))
}

async fn validate_secret_ref(
    state: &AppStateRef,
    kind: ProviderKind,
    secret_id: Option<Uuid>,
) -> ApiResult<()> {
    match secret_id {
        Some(id) => {
            if state.secrets.platform_secret(id).await?.is_none() {
                return Err(ApiError::bad_request(
                    "credentials_secret_id does not exist",
                ));
            }
            Ok(())
        }
        None if requires_credentials(kind) => Err(ApiError::bad_request(
            "credentials_secret_id is required for this provider",
        )),
        None => Ok(()),
    }
}

/// Deletes an infrastructure provider and its sealed credentials.
#[utoipa::path(delete, path = "/api/v1/platform/infrastructure/providers/{id}", tag = "platform",
    params(("id" = Uuid, Path)), responses((status = 204)))]
pub async fn delete(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let audit = AuditEntry::new(
        Some(authed.actor.user.id),
        "infrastructure_provider.delete",
        format!("infrastructure_provider:{id}"),
    );
    state
        .infrastructure
        .delete_infrastructure_provider(id, audit)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn has_secret_setting(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(object) => object.iter().any(|(key, value)| {
            let key = key.to_ascii_lowercase();
            ["secret", "token", "password", "credential", "private_key"]
                .iter()
                .any(|needle| key.contains(needle))
                || has_secret_setting(value)
        }),
        serde_json::Value::Array(items) => items.iter().any(has_secret_setting),
        _ => false,
    }
}
