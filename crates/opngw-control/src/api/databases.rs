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
        .route("/tenants/{tenant}/databases/{id}/replicas", get(replicas))
        .route("/tenants/{tenant}/databases/regions", get(regions))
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
    /// The application resource the database belongs to (a `kind: sqlite` resource of an
    /// environment, ADR-0065); null for a database made on its own. Manual branches (ADR-0120
    /// addendum) exist only for these.
    pub application: Option<DatabaseApplication>,
}

/// The application, environment and resource a database belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct DatabaseApplication {
    pub id: Uuid,
    pub environment: String,
    /// The resource name in the application's manifest.
    pub resource: String,
}

fn application((id, environment, resource): (Uuid, String, String)) -> DatabaseApplication {
    DatabaseApplication {
        id,
        environment,
        resource,
    }
}

/// Cloudflare D1's `read_replication` (ADR-0125), with regions (ADR-0125 addendum).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadReplication {
    /// `disabled` (the default) or `auto`: a replica on every other database node of the replica
    /// regions; queries of sessions read from it, writes go to the primary.
    pub mode: String,
    /// Region of the primary, chosen when the database is created (D1's location hint): the
    /// oldest database node of that region keeps it. Absent: the oldest database node of all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_region: Option<String>,
    /// Regions whose database nodes run replicas with `auto`; empty: every region.
    #[serde(default)]
    pub regions: Vec<String>,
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

/// Checks regions against those of the approved database nodes (ADR-0125 addendum); returns
/// them sorted without duplicates.
async fn known_regions(
    state: &AppStateRef,
    regions: impl IntoIterator<Item = &String>,
) -> ApiResult<Vec<String>> {
    let nodes = state.databases.database_nodes().await?;
    let known: std::collections::BTreeSet<&str> =
        nodes.iter().filter_map(|n| n.region.as_deref()).collect();
    let mut out: Vec<String> = Vec::new();
    for region in regions {
        if !known.contains(region.as_str()) {
            return Err(ApiError::bad_request(format!(
                "no database node in region {region:?} (regions: {})",
                known.iter().copied().collect::<Vec<_>>().join(", ")
            )));
        }
        out.push(region.clone());
    }
    out.sort();
    out.dedup();
    if out.len() > 32 {
        return Err(ApiError::bad_request("at most 32 regions"));
    }
    Ok(out)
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

fn view(d: HostedDatabase, link: Option<DatabaseApplication>) -> DatabaseView {
    DatabaseView {
        id: d.id,
        name: d.name,
        max_bytes: d.max_bytes,
        created_at: crate::clock::format(d.created_at),
        restored_to: d.restore.map(|(_, at)| crate::clock::format(at)),
        kind: d.kind,
        read_replication: ReadReplication {
            mode: d.read_replication,
            primary_region: d.primary_region,
            regions: d.replica_regions,
        },
        application: link,
    }
}

/// A database with the application resource it belongs to.
async fn linked(state: &AppStateRef, d: HostedDatabase) -> ApiResult<DatabaseView> {
    let link = state.databases.database_resource(d.id).await?;
    Ok(view(d, link.map(application)))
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
    // The links of the whole page in one query.
    let ids: Vec<Uuid> = list.iter().map(|d| d.id).collect();
    let mut links = state.databases.database_resources(&ids).await?;
    Ok(Json(DatabasePage {
        databases: list
            .into_iter()
            .map(|d| {
                let link = links.remove(&d.id).map(application);
                view(d, link)
            })
            .collect(),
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
    Ok(Json(
        linked(&state, owned(&state, tenant, id).await?).await?,
    ))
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
    let primary_region = match input
        .read_replication
        .as_ref()
        .and_then(|r| r.primary_region.as_ref())
    {
        Some(region) => known_regions(&state, [region]).await?.pop(),
        None => None,
    };
    let replica_regions = match &input.read_replication {
        Some(r) => known_regions(&state, &r.regions).await?,
        None => Vec::new(),
    };
    let database = HostedDatabase {
        id: Uuid::new_v4(),
        tenant_id: tenant,
        name: input.name,
        max_bytes,
        created_at: crate::clock::now(),
        restore: None,
        kind: "sqlite".into(),
        read_replication,
        primary_region,
        replica_regions,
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
        "read_replication": {
            "mode": database.read_replication,
            "primary_region": database.primary_region,
            "regions": database.replica_regions,
        },
    }));
    state.databases.create_database(&database, entry).await?;
    state.database_hub.notify();
    // A database made here belongs to no application.
    Ok((StatusCode::CREATED, Json(view(database, None))))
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
    // The primary stays where it was created: moving it would move the database.
    if input
        .read_replication
        .primary_region
        .as_ref()
        .is_some_and(|r| Some(r) != before.primary_region.as_ref())
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "primary_region_fixed",
            "the primary region is chosen when the database is created",
        ));
    }
    let regions = known_regions(&state, &input.read_replication.regions).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "database.update",
        format!("database:{id}"),
    )
    .before(serde_json::json!({ "read_replication": {
        "mode": before.read_replication, "regions": before.replica_regions,
    } }))
    .after(serde_json::json!({ "read_replication": { "mode": mode, "regions": regions } }));
    state
        .databases
        .set_read_replication(tenant, id, (&mode, &regions), entry)
        .await?;
    state.database_hub.notify();
    // The gateways' binding targets per region follow (ADR-0125 addendum).
    super::config::republish(&state, None).await?;
    Ok(Json(
        linked(&state, owned(&state, tenant, id).await?).await?,
    ))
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
        Json(linked(&state, owned(&state, tenant, id).await?).await?),
    ))
}

/// A database node holding a copy of a database (ADR-0125 addendum).
#[derive(Debug, Serialize, ToSchema)]
pub struct ReplicaView {
    pub node_id: Uuid,
    pub node: String,
    pub region: Option<String>,
    /// `primary` or `replica`.
    pub role: String,
    /// What the node reports for the database (`GET /v1/databases/{id}/replication`): role,
    /// `bookmark`, `primary_bookmark`, `lag_commits`, `lag_ms`, `snapshots`, `snapshot_reason`,
    /// `last_pull_at` and `error`; `null` when the node did not answer.
    #[schema(value_type = Object)]
    pub status: Option<serde_json::Value>,
}

/// A region with database nodes.
#[derive(Debug, Serialize, ToSchema)]
pub struct DatabaseRegion {
    pub region: String,
    /// Approved database nodes in it.
    pub nodes: u64,
}

/// Where databases can live (ADR-0125 addendum): the regions of the approved database nodes, for
/// a database's `primary_region` and replica `regions`.
#[derive(Debug, Serialize, ToSchema)]
pub struct DatabaseRegions {
    /// By name.
    pub regions: Vec<DatabaseRegion>,
    /// The region of the oldest database node, where a primary without `primary_region` lives.
    pub default_region: Option<String>,
    /// Approved database nodes without a region (their setup key named none).
    pub nodes_without_region: u64,
}

/// The regions of the approved database nodes: what a database's `primary_region` and
/// replica `regions` may name (`GET /regions` lists the gateways' regions instead).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/databases/regions", tag = "databases",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, body = DatabaseRegions), (status = 404, body = super::ErrorBody)))]
pub async fn regions(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<DatabaseRegions>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
    let nodes = state.databases.database_nodes().await?;
    Ok(Json(region_list(&nodes)))
}

/// [`regions`] of the approved database nodes, oldest first.
fn region_list(nodes: &[crate::store::DatabaseNode]) -> DatabaseRegions {
    let mut counts: std::collections::BTreeMap<&str, u64> = std::collections::BTreeMap::new();
    let mut without = 0;
    for node in nodes {
        match node.region.as_deref() {
            Some(region) => *counts.entry(region).or_default() += 1,
            None => without += 1,
        }
    }
    DatabaseRegions {
        regions: counts
            .into_iter()
            .map(|(region, nodes)| DatabaseRegion {
                region: region.to_owned(),
                nodes,
            })
            .collect(),
        default_region: nodes.first().and_then(|n| n.region.clone()),
        nodes_without_region: without,
    }
}

/// The copies of a database, the primary's first.
#[derive(Debug, Serialize, ToSchema)]
pub struct ReplicaPage {
    pub replicas: Vec<ReplicaView>,
    pub total: i64,
}

/// Where a database lives: its primary and replicas with their regions and lag (ADR-0125
/// addendum), read from each node.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/databases/{id}/replicas", tag = "databases",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), PageQuery),
    responses((status = 200, body = ReplicaPage), (status = 404, body = super::ErrorBody)))]
pub async fn replicas(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Query(page): Query<PageQuery>,
) -> ApiResult<Json<ReplicaPage>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
    let database = owned(&state, tenant, id).await?;
    let nodes = state.databases.database_nodes().await?;
    let holders = crate::databases::holders(&nodes, crate::databases::Replication::of(&database));
    let total = i64::try_from(holders.len()).unwrap_or(i64::MAX);
    let (offset, limit) = page.range();
    let token = match state.vault.as_deref() {
        Some(vault) => crate::storage::editor_token(state.storage.as_ref(), vault, id)
            .await
            .ok(),
        None => None,
    };
    let mut out = Vec::new();
    for (node, primary) in holders
        .into_iter()
        .skip(usize::try_from(offset).unwrap_or(0))
        .take(usize::try_from(limit).unwrap_or(0))
    {
        let name = state
            .config
            .node(node.id)
            .await?
            .map_or_else(|| node.id.to_string(), |n| n.name);
        let status = match (&node.url, &token) {
            (Some(url), Some(token)) => replication_status(url, id, token).await,
            _ => None,
        };
        out.push(ReplicaView {
            node_id: node.id,
            node: name,
            region: node.region.clone(),
            role: if primary { "primary" } else { "replica" }.into(),
            status,
        });
    }
    Ok(Json(ReplicaPage {
        replicas: out,
        total,
    }))
}

/// A node's replication status of a database, or `None` when it does not answer in time.
async fn replication_status(url: &str, database: Uuid, token: &str) -> Option<serde_json::Value> {
    use http_body_util::BodyExt as _;
    let request = hyper::Request::get(format!(
        "{}/v1/databases/{database}/replication",
        url.trim_end_matches('/')
    ))
    .header(hyper::header::AUTHORIZATION, format!("Bearer {token}"))
    .body(http_body_util::Empty::<bytes::Bytes>::new())
    .ok()?;
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build_http::<http_body_util::Empty<bytes::Bytes>>();
    let response = tokio::time::timeout(std::time::Duration::from_secs(3), client.request(request))
        .await
        .ok()?
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let bytes = http_body_util::Limited::new(response.into_body(), 64 * 1024)
        .collect()
        .await
        .ok()?
        .to_bytes();
    serde_json::from_slice(&bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regions_count_the_database_nodes() {
        let node = |region: Option<&str>| crate::store::DatabaseNode {
            id: Uuid::new_v4(),
            software_version: None,
            url: None,
            region: region.map(str::to_owned),
        };
        let list = region_list(&[
            node(Some("eu-central")),
            node(None),
            node(Some("us-east")),
            node(Some("eu-central")),
        ]);
        let found: Vec<(&str, u64)> = list
            .regions
            .iter()
            .map(|r| (r.region.as_str(), r.nodes))
            .collect();
        assert_eq!(found, [("eu-central", 2), ("us-east", 1)]);
        assert_eq!(list.default_region.as_deref(), Some("eu-central"));
        assert_eq!(list.nodes_without_region, 1);
        let empty = region_list(&[]);
        assert!(empty.regions.is_empty() && empty.default_region.is_none());
    }
}
