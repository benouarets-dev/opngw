//! SQLite databases and their tokens (M19, ADR-0065). A token is shown once, when it is created;
//! only its SHA-256 is stored and handed to the database nodes.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::realms::PageQuery;
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::auth::Token;
use crate::domain::Permission;
use crate::store::{DatabaseToken, HostedDatabase};

/// Most tokens of one database.
const MAX_TOKENS: usize = 20;

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/databases",
            get(databases).post(create_database),
        )
        .route(
            "/tenants/{tenant}/databases/{id}",
            get(database).patch(update_database).delete(delete_database),
        )
        .route(
            "/tenants/{tenant}/databases/{id}/tokens",
            get(tokens).post(create_token),
        )
        .route(
            "/tenants/{tenant}/databases/{id}/restore",
            axum::routing::post(restore),
        )
        .route(
            "/tenants/{tenant}/databases/{id}/tokens/{token}",
            delete(delete_token),
        )
}

/// A database.
#[derive(Debug, Serialize, ToSchema)]
pub struct DatabaseView {
    pub id: Uuid,
    pub name: String,
    /// Largest database file in bytes.
    pub max_bytes: u64,
    pub created_at: String,
    /// The time of the last requested point-in-time restore.
    pub restored_to: Option<String>,
    /// `sqlite`; `kv` for a KV namespace, `queues` for an environment's queues (ADR-0090).
    pub kind: String,
    /// Read replicas on the other database nodes (ADR-0125), as Cloudflare D1 names it.
    pub read_replication: ReadReplication,
}

/// Cloudflare D1's `read_replication` (ADR-0125).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadReplication {
    /// `disabled` (the default) or `auto`: a replica on every other database node; queries of
    /// sessions read from it, writes go to the primary.
    pub mode: String,
}

/// Changes to a database.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DatabaseUpdate {
    pub read_replication: ReadReplication,
}

fn replication_mode(input: &ReadReplication) -> ApiResult<String> {
    match input.mode.as_str() {
        "disabled" | "auto" => Ok(input.mode.clone()),
        _ => Err(ApiError::bad_request(
            "read_replication.mode is disabled or auto",
        )),
    }
}

/// A page of databases by name.
#[derive(Debug, Serialize, ToSchema)]
pub struct DatabasePage {
    pub databases: Vec<DatabaseView>,
    pub total: i64,
}

/// A new database.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DatabaseInput {
    /// 1–63 lowercase letters, digits and hyphens; unique in the tenant.
    pub name: String,
    /// Size limit in bytes (default 1 GiB, at most 10 GiB).
    pub max_bytes: Option<u64>,
    /// Default `{"mode": "disabled"}`.
    pub read_replication: Option<ReadReplication>,
}

/// A token without its secret.
#[derive(Debug, Serialize, ToSchema)]
pub struct TokenView {
    pub id: Uuid,
    pub name: String,
    pub created_at: String,
}

/// A new token.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TokenInput {
    /// 1–100 characters.
    pub name: String,
}

/// A created token with its secret (shown only now).
#[derive(Serialize, ToSchema)]
pub struct CreatedToken {
    #[serde(flatten)]
    pub token: TokenView,
    /// `Authorization: Bearer <token>` for `POST /v1/databases/{id}/query` on the database node.
    pub token_secret: String,
}

impl std::fmt::Debug for CreatedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreatedToken")
            .field("token", &self.token)
            .finish_non_exhaustive()
    }
}

fn view(d: HostedDatabase) -> DatabaseView {
    DatabaseView {
        id: d.id,
        name: d.name,
        max_bytes: d.max_bytes,
        created_at: crate::clock::format(d.created_at),
        restored_to: d.restore.map(|(_, at)| crate::clock::format(at)),
        kind: d.kind,
        read_replication: ReadReplication {
            mode: d.read_replication,
        },
    }
}

/// A point in time to restore a database to.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RestoreInput {
    /// RFC 3339; within the last seven days (the backups kept).
    pub at: String,
}

fn token_view(t: DatabaseToken) -> TokenView {
    TokenView {
        id: t.id,
        name: t.name,
        created_at: crate::clock::format(t.created_at),
    }
}

async fn owned(state: &AppStateRef, tenant: Uuid, id: Uuid) -> ApiResult<HostedDatabase> {
    state
        .databases
        .database(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)
}

/// The tenant's databases.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/databases", tag = "databases",
    params(("tenant" = Uuid, Path), PageQuery),
    responses((status = 200, body = DatabasePage)))]
pub async fn databases(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<DatabasePage>> {
    tenant_scope(&state, &authed, tenant).await?;
    let (offset, limit) = query.range();
    let (list, total) = state
        .databases
        .databases(tenant, query.q.trim(), offset, limit)
        .await?;
    Ok(Json(DatabasePage {
        databases: list.into_iter().map(view).collect(),
        total,
    }))
}

/// One database.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/databases/{id}", tag = "databases",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = DatabaseView)))]
pub async fn database(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<DatabaseView>> {
    tenant_scope(&state, &authed, tenant).await?;
    Ok(Json(view(owned(&state, tenant, id).await?)))
}

/// Creates a database.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/databases", tag = "databases",
    request_body = DatabaseInput, params(("tenant" = Uuid, Path)),
    responses((status = 201, body = DatabaseView), (status = 409, description = "name taken")))]
pub async fn create_database(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<DatabaseInput>,
) -> ApiResult<(StatusCode, Json<DatabaseView>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    if !crate::domain::is_valid_slug(&input.name) {
        return Err(ApiError::bad_request(
            "a database name has 1–63 lowercase letters, digits and hyphens",
        ));
    }
    let max_bytes = input
        .max_bytes
        .unwrap_or(crate::databases::DEFAULT_MAX_BYTES);
    if !(1024 * 1024..=crate::databases::MAX_BYTES).contains(&max_bytes) {
        return Err(ApiError::bad_request("max_bytes is 1 MiB to 10 GiB"));
    }
    let read_replication = input
        .read_replication
        .as_ref()
        .map(replication_mode)
        .transpose()?
        .unwrap_or_else(|| "disabled".into());
    let database = HostedDatabase {
        id: Uuid::new_v4(),
        tenant_id: tenant,
        name: input.name,
        max_bytes,
        created_at: crate::clock::now(),
        restore: None,
        kind: "sqlite".into(),
        read_replication,
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "database.create",
        format!("database:{}", database.id),
    )
    .after(serde_json::json!({
        "name": database.name,
        "max_bytes": max_bytes,
        "read_replication": { "mode": database.read_replication },
    }));
    state.databases.create_database(&database, entry).await?;
    state.database_hub.notify();
    Ok((StatusCode::CREATED, Json(view(database))))
}

/// Changes a database: its read replication (ADR-0125).
#[utoipa::path(patch, path = "/api/v1/tenants/{tenant}/databases/{id}", tag = "databases",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    request_body = DatabaseUpdate,
    responses((status = 200, body = DatabaseView)))]
pub async fn update_database(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<DatabaseUpdate>,
) -> ApiResult<Json<DatabaseView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let mode = replication_mode(&input.read_replication)?;
    let before = owned(&state, tenant, id).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "database.update",
        format!("database:{id}"),
    )
    .before(serde_json::json!({ "read_replication": { "mode": before.read_replication } }))
    .after(serde_json::json!({ "read_replication": { "mode": mode } }));
    state
        .databases
        .set_read_replication(tenant, id, &mode, entry)
        .await?;
    state.database_hub.notify();
    Ok(Json(view(owned(&state, tenant, id).await?)))
}

/// Removes a database; database nodes delete its file.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/databases/{id}", tag = "databases",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 204)))]
pub async fn delete_database(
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
        "database.delete",
        format!("database:{id}"),
    );
    state.databases.delete_database(tenant, id, entry).await?;
    state.database_hub.notify();
    Ok(StatusCode::NO_CONTENT)
}

/// The tokens of a database (without secrets).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/databases/{id}/tokens", tag = "databases",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = [TokenView])))]
pub async fn tokens(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<Vec<TokenView>>> {
    tenant_scope(&state, &authed, tenant).await?;
    owned(&state, tenant, id).await?;
    let list = state.databases.database_tokens(id).await?;
    Ok(Json(list.into_iter().map(token_view).collect()))
}

/// Creates a token; the response holds the secret, which is not shown again.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/databases/{id}/tokens", tag = "databases",
    request_body = TokenInput, params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 201, body = CreatedToken)))]
pub async fn create_token(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<TokenInput>,
) -> ApiResult<(StatusCode, Json<CreatedToken>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    owned(&state, tenant, id).await?;
    let name = input.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::bad_request("name must have 1–100 characters"));
    }
    if state.databases.database_tokens(id).await?.len() >= MAX_TOKENS {
        return Err(ApiError::bad_request("a database has at most 20 tokens"));
    }
    let secret = Token::generate();
    let token = DatabaseToken {
        id: Uuid::new_v4(),
        database_id: id,
        name,
        created_at: crate::clock::now(),
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "database.token.create",
        format!("database:{id}"),
    )
    .after(serde_json::json!({ "token": token.id, "name": token.name }));
    state
        .databases
        .create_database_token(&token, &secret.hash, entry)
        .await?;
    state.database_hub.notify();
    Ok((
        StatusCode::CREATED,
        Json(CreatedToken {
            token: token_view(token),
            token_secret: secret.secret,
        }),
    ))
}

/// Revokes a token.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/databases/{id}/tokens/{token}",
    tag = "databases",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("token" = Uuid, Path)),
    responses((status = 204)))]
pub async fn delete_token(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, token)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    owned(&state, tenant, id).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "database.token.delete",
        format!("database:{id}"),
    )
    .after(serde_json::json!({ "token": token }));
    state
        .databases
        .delete_database_token(id, token, entry)
        .await?;
    state.database_hub.notify();
    Ok(StatusCode::NO_CONTENT)
}

/// Restores a database to a point in time from its backups; the database node applies it within
/// seconds. Every change after that time is lost (it stays in older backups for a while).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/databases/{id}/restore", tag = "databases",
    request_body = RestoreInput, params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 202, body = DatabaseView)))]
pub async fn restore(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<RestoreInput>,
) -> ApiResult<(StatusCode, Json<DatabaseView>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    owned(&state, tenant, id).await?;
    let at = time::OffsetDateTime::parse(
        input.at.trim(),
        &time::format_description::well_known::Rfc3339,
    )
    .map_err(|_| ApiError::bad_request("at is an RFC 3339 time"))?;
    let now = crate::clock::now();
    if at > now || at < now - time::Duration::days(7) {
        return Err(ApiError::bad_request(
            "a database can be restored to a time within the last seven days",
        ));
    }
    let entry = audit(
        &authed,
        org,
        tenant,
        "database.restore",
        format!("database:{id}"),
    )
    .after(serde_json::json!({ "at": crate::clock::format(at) }));
    state
        .databases
        .request_database_restore(tenant, id, (Uuid::new_v4(), at), entry)
        .await?;
    state.database_hub.notify();
    Ok((
        StatusCode::ACCEPTED,
        Json(view(owned(&state, tenant, id).await?)),
    ))
}
