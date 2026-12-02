//! Setup keys, node approval and credential rotation (PLAN §6.5, ADR-0023).

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use opngw_core::NodeRole;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::auth::Token;
use crate::clock;
use crate::domain::{Permission, Scope};
use crate::gateway::{SetupKey, SetupKeyState};

/// Prefix of setup key secrets (recognizable in secret scanners and logs).
pub const SETUP_KEY_PREFIX: &str = "opngw_setup_";
/// Longest validity of a setup key.
const MAX_TTL_HOURS: i64 = 24 * 30;
/// Most joins per setup key.
const MAX_USES: i64 = 1000;

/// Setup key to create.
#[derive(Deserialize, ToSchema)]
pub struct SetupKeyInput {
    /// Label.
    pub name: String,
    /// `gateway` or `edge`.
    #[schema(value_type = String)]
    pub role: NodeRole,
    /// Region of the joining nodes (`a-z`, `0-9`, `-`).
    pub region: Option<String>,
    /// Validity in hours (1 – 720).
    pub ttl_hours: i64,
    /// Joins allowed (1 – 1000).
    pub max_uses: i64,
    /// Nodes wait for approval before they get configuration.
    #[serde(default)]
    pub requires_approval: bool,
}

/// A created setup key; the secret is shown exactly once.
#[derive(Serialize, ToSchema)]
pub struct SetupKeyCreated {
    /// Setup key.
    pub key: SetupKey,
    /// Secret for `OPNGW_SETUP_KEY` or `sync.setup_key_file`.
    pub secret: String,
}

/// Validates an optional region name.
pub(super) fn region(region: Option<&str>) -> ApiResult<Option<String>> {
    match region.map(str::trim).filter(|r| !r.is_empty()) {
        None => Ok(None),
        Some(r) if crate::domain::is_valid_slug(r) => Ok(Some(r.to_owned())),
        Some(_) => Err(ApiError::bad_request(
            "region must be 1–63 characters a-z, 0-9 and '-'",
        )),
    }
}

/// A setup key with its current state.
#[derive(Serialize, ToSchema)]
pub struct SetupKeyView {
    /// Setup key.
    #[serde(flatten)]
    pub key: SetupKey,
    /// Whether nodes can join with it now.
    pub state: SetupKeyState,
}

/// Setup keys, newest first.
#[utoipa::path(get, path = "/api/v1/setup-keys", tag = "configuration",
    responses((status = 200, body = Vec<SetupKeyView>)))]
pub async fn setup_keys(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<Vec<SetupKeyView>>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let now = clock::now();
    let keys = state.config.setup_keys().await?;
    Ok(Json(
        keys.into_iter()
            .map(|key| SetupKeyView {
                state: key.state(now),
                key,
            })
            .collect(),
    ))
}

/// Creates a setup key and returns its secret once.
#[utoipa::path(post, path = "/api/v1/setup-keys", tag = "configuration", request_body = SetupKeyInput,
    responses((status = 201, body = SetupKeyCreated), (status = 400, body = super::ErrorBody)))]
pub async fn create_setup_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<SetupKeyInput>,
) -> ApiResult<Response> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let name = input.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::bad_request("name must be 1–100 characters"));
    }
    if !(1..=MAX_TTL_HOURS).contains(&input.ttl_hours) {
        return Err(ApiError::bad_request("ttl_hours must be 1–720"));
    }
    if !(1..=MAX_USES).contains(&input.max_uses) {
        return Err(ApiError::bad_request("max_uses must be 1–1000"));
    }
    let now = clock::now();
    let key = SetupKey {
        id: Uuid::now_v7(),
        name,
        role: input.role,
        region: region(input.region.as_deref())?,
        expires_at: now + time::Duration::hours(input.ttl_hours),
        max_uses: input.max_uses,
        uses: 0,
        requires_approval: input.requires_approval,
        revoked_at: None,
        created_at: now,
    };
    let token = Token::generate();
    let secret = format!("{SETUP_KEY_PREFIX}{}", token.secret);
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "setup_key.create",
        format!("setup_key:{}", key.id),
    )
    .after(&key);
    state
        .config
        .create_setup_key(&key, &crate::auth::hash_token(&secret), entry)
        .await?;
    Ok((StatusCode::CREATED, Json(SetupKeyCreated { key, secret })).into_response())
}

/// Revokes a setup key; nodes that already joined stay.
#[utoipa::path(delete, path = "/api/v1/setup-keys/{id}", tag = "configuration",
    params(("id" = Uuid, Path)), responses((status = 204)))]
pub async fn revoke_setup_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "setup_key.revoke",
        format!("setup_key:{id}"),
    );
    state.config.revoke_setup_key(id, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Approves a node that joined with an approval-requiring setup key.
#[utoipa::path(post, path = "/api/v1/nodes/{id}/approve", tag = "configuration",
    params(("id" = Uuid, Path)), responses((status = 204)))]
pub async fn approve_node(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "node.approve",
        format!("node:{id}"),
    );
    state.config.approve_node(id, entry).await?;
    // The node becomes a member of node-to-node mTLS.
    super::republish(&state, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Asks a node to rotate its token and certificates within a minute.
#[utoipa::path(post, path = "/api/v1/nodes/{id}/rotate", tag = "configuration",
    params(("id" = Uuid, Path)), responses((status = 204)))]
pub async fn rotate_node(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "node.rotate",
        format!("node:{id}"),
    );
    state.config.request_rotation(id, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}
