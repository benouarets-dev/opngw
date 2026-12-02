//! Log export destinations of a tenant (ADR-0040). Tenant admins manage them: they send the
//! tenant's logs to systems outside the installation.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::domain::Permission;
use crate::export::{
    Cursors, ExportKind, LogExport, LogStream, check_endpoint, new_webhook_secret, secret_context,
};

/// Destinations per tenant at most.
const MAX_EXPORTS: usize = 10;

/// A new destination.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExportInput {
    /// Label.
    pub name: String,
    /// `webhook`, `syslog` or `otlp`.
    pub kind: ExportKind,
    /// `https://…` (webhook, OTLP) or `tls://host:port` (syslog).
    pub endpoint: String,
    /// `traffic`, `security_events`, `audit` (at least one).
    pub streams: Vec<LogStream>,
    /// OTLP only: bearer token for the collector (stored sealed).
    pub token: Option<String>,
}

/// Changes of a destination.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExportUpdate {
    /// Label.
    pub name: Option<String>,
    /// Exported streams.
    pub streams: Option<Vec<LogStream>>,
    /// Switch sending on or off.
    pub enabled: Option<bool>,
}

/// A created destination; `secret` (webhooks: the signing key) is shown once.
#[derive(Serialize, ToSchema)]
pub struct ExportCreated {
    /// The destination.
    pub export: LogExport,
    /// Signing key of a webhook (`opngw_whsec_…`).
    pub secret: Option<String>,
}

fn check_streams(streams: &mut Vec<LogStream>) -> ApiResult<()> {
    let mut seen = Vec::new();
    streams.retain(|s| {
        let new = !seen.contains(s);
        seen.push(*s);
        new
    });
    if streams.is_empty() {
        return Err(ApiError::bad_request("choose at least one stream"));
    }
    Ok(())
}

fn check_name(name: &str) -> ApiResult<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::bad_request("name: 1–100 characters"));
    }
    Ok(name.to_owned())
}

/// Log export destinations with their status.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/log-exports", tag = "logs",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = Vec<LogExport>)))]
pub async fn list(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Vec<LogExport>>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::MembersManage, scope)?;
    Ok(Json(state.config.log_exports(tenant).await?))
}

/// Adds a destination; it receives records from now on.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/log-exports", tag = "logs",
    request_body = ExportInput, params(("tenant" = Uuid, Path)),
    responses((status = 201, body = ExportCreated), (status = 400, body = super::ErrorBody)))]
pub async fn create(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(mut input): Json<ExportInput>,
) -> ApiResult<(StatusCode, Json<ExportCreated>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::MembersManage, scope)?;
    let name = check_name(&input.name)?;
    let endpoint = input.endpoint.trim().to_owned();
    check_endpoint(input.kind, &endpoint).map_err(ApiError::bad_request)?;
    check_streams(&mut input.streams)?;
    if state.config.log_exports(tenant).await?.len() >= MAX_EXPORTS {
        return Err(ApiError::bad_request(format!(
            "at most {MAX_EXPORTS} log exports per tenant"
        )));
    }
    let id = Uuid::now_v7();
    let token = input
        .token
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty());
    let (secret, shown) = match input.kind {
        ExportKind::Webhook => {
            let secret = new_webhook_secret().map_err(|e| ApiError::internal(&e))?;
            (Some(secret.clone()), Some(secret))
        }
        ExportKind::Otlp => (token, None),
        ExportKind::Syslog if token.is_some() => {
            return Err(ApiError::bad_request("syslog destinations take no token"));
        }
        ExportKind::Syslog => (None, None),
    };
    let sealed = match secret {
        Some(secret) => {
            let vault = state.vault.as_ref().ok_or_else(|| {
                ApiError::bad_request(
                    "webhooks and OTLP tokens need [pki] in control.toml (the secret is sealed)",
                )
            })?;
            Some(vault.seal(&secret_context(id), secret.as_bytes())?)
        }
        None => None,
    };
    let export = LogExport {
        id,
        tenant_id: tenant,
        name,
        kind: input.kind,
        endpoint,
        streams: input.streams,
        enabled: true,
        secret: sealed,
        cursors: Cursors::default(),
        created_at: crate::clock::now(),
        last_success_at: None,
        last_error: None,
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "log_export.create",
        format!("log_export:{id}"),
    )
    .after(&export);
    let export = state.config.create_log_export(&export, entry).await?;
    Ok((
        StatusCode::CREATED,
        Json(ExportCreated {
            export,
            secret: shown,
        }),
    ))
}

/// Renames a destination, changes its streams or switches it on or off.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/log-exports/{id}", tag = "logs",
    request_body = ExportUpdate, params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = LogExport)))]
pub async fn update(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<ExportUpdate>,
) -> ApiResult<Json<LogExport>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::MembersManage, scope)?;
    let before = state
        .config
        .log_exports(tenant)
        .await?
        .into_iter()
        .find(|e| e.id == id)
        .ok_or_else(ApiError::not_found)?;
    let mut export = before.clone();
    if let Some(name) = input.name {
        export.name = check_name(&name)?;
    }
    if let Some(mut streams) = input.streams {
        check_streams(&mut streams)?;
        export.streams = streams;
    }
    if let Some(enabled) = input.enabled {
        export.enabled = enabled;
    }
    let entry = audit(
        &authed,
        org,
        tenant,
        "log_export.update",
        format!("log_export:{id}"),
    )
    .before(&before)
    .after(&export);
    state.config.update_log_export(&export, entry).await?;
    Ok(Json(export))
}

/// Removes a destination.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/log-exports/{id}", tag = "logs",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)), responses((status = 204)))]
pub async fn delete(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::MembersManage, scope)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "log_export.delete",
        format!("log_export:{id}"),
    );
    state.config.delete_log_export(tenant, id, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}
