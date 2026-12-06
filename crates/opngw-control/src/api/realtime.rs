//! Realtime (ADR-0154): TURN keys of a tenant, its realtime usage, and the Cloudflare-compatible
//! credentials API under `/realtime/v1`.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::realms::PageQuery;
use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::auth::{self, Token};
use crate::clock;
use crate::domain::Permission;
use crate::realtime::IceServer;
use crate::store::{RealtimeUsageDay, TurnKey};

/// Prefix of a TURN key's API token.
const TOKEN_PREFIX: &str = "opngw_turn_";

/// A TURN key, in Cloudflare's shape.
#[derive(Debug, Serialize, ToSchema)]
pub struct TurnKeyView {
    pub uid: Uuid,
    pub name: String,
    /// The application the key belongs to, if any.
    pub application_id: Option<Uuid>,
    /// Set for the key of an environment's `realtime` binding.
    pub environment: Option<String>,
    pub created: String,
    pub modified: String,
}

/// A new TURN key with its API token, shown once.
#[derive(Debug, Serialize, ToSchema)]
pub struct CreatedTurnKey {
    #[serde(flatten)]
    pub info: TurnKeyView,
    /// Bearer token of the credentials API (Cloudflare's name).
    pub key: String,
}

/// A page of TURN keys.
#[derive(Debug, Serialize, ToSchema)]
pub struct TurnKeyPage {
    pub keys: Vec<TurnKeyView>,
    pub total: i64,
}

/// A new TURN key.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TurnKeyInput {
    pub name: String,
    #[serde(default)]
    pub application_id: Option<Uuid>,
}

/// A new name.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TurnKeyUpdate {
    pub name: String,
}

/// Days of usage to read.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct UsageQuery {
    /// 1–90, default 30.
    pub days: Option<u32>,
}

/// A tenant's realtime usage by day, kind (`turn`, `sfu`) and subject (key or app uid).
#[derive(Debug, Serialize, ToSchema)]
pub struct RealtimeUsage {
    pub since: String,
    pub days: Vec<RealtimeUsageDay>,
}

fn view(key: TurnKey) -> TurnKeyView {
    TurnKeyView {
        uid: key.id,
        name: key.name,
        application_id: key.application_id,
        environment: key.environment,
        created: clock::format(key.created_at),
        modified: clock::format(key.updated_at),
    }
}

fn valid_name(name: &str) -> ApiResult<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::bad_request("name must have 1–100 characters"));
    }
    Ok(name.to_owned())
}

/// The tenant's TURN keys.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realtime/turn/keys", tag = "realtime",
    params(("tenant" = Uuid, Path), PageQuery), responses((status = 200, body = TurnKeyPage)))]
pub async fn keys(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<TurnKeyPage>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
    let (offset, limit) = query.range();
    let (keys, total) = state.config.turn_keys(tenant, offset, limit).await?;
    Ok(Json(TurnKeyPage {
        keys: keys.into_iter().map(view).collect(),
        total,
    }))
}

/// Creates a TURN key; its API token is not shown again.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/realtime/turn/keys", tag = "realtime",
    request_body = TurnKeyInput, params(("tenant" = Uuid, Path)),
    responses((status = 201, body = CreatedTurnKey), (status = 400, body = super::ErrorBody)))]
pub async fn create_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<TurnKeyInput>,
) -> ApiResult<(StatusCode, Json<CreatedTurnKey>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let name = valid_name(&input.name)?;
    if let Some(application) = input.application_id {
        super::browser::application_of(&state, tenant, application).await?;
    }
    master(&state).await?;
    let token = format!("{TOKEN_PREFIX}{}", Token::generate().secret);
    let now = clock::now();
    let key = TurnKey {
        id: Uuid::now_v7(),
        tenant_id: tenant,
        application_id: input.application_id,
        environment: None,
        name,
        token_hash: auth::hash_token(&token),
        created_at: now,
        updated_at: now,
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "realtime.turn_key.create",
        format!("turn-key:{}", key.id),
    )
    .after(serde_json::json!({ "name": key.name, "application_id": key.application_id }));
    state.config.create_turn_key(&key, Some(entry)).await?;
    super::republish(&state, None).await?;
    Ok((
        StatusCode::CREATED,
        Json(CreatedTurnKey {
            info: view(key),
            key: token,
        }),
    ))
}

async fn tenant_key(state: &AppState, tenant: Uuid, id: Uuid) -> ApiResult<TurnKey> {
    state
        .config
        .turn_key(id)
        .await?
        .filter(|k| k.tenant_id == tenant)
        .ok_or_else(ApiError::not_found)
}

/// One TURN key.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realtime/turn/keys/{id}", tag = "realtime",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = TurnKeyView), (status = 404, body = super::ErrorBody)))]
pub async fn key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<TurnKeyView>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
    Ok(Json(view(tenant_key(&state, tenant, id).await?)))
}

/// Renames a TURN key.
#[utoipa::path(patch, path = "/api/v1/tenants/{tenant}/realtime/turn/keys/{id}", tag = "realtime",
    request_body = TurnKeyUpdate, params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = TurnKeyView), (status = 404, body = super::ErrorBody)))]
pub async fn update_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<TurnKeyUpdate>,
) -> ApiResult<Json<TurnKeyView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let name = valid_name(&input.name)?;
    let before = tenant_key(&state, tenant, id).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "realtime.turn_key.update",
        format!("turn-key:{id}"),
    )
    .before(serde_json::json!({ "name": before.name }))
    .after(serde_json::json!({ "name": name }));
    state
        .config
        .rename_turn_key(tenant, id, &name, entry)
        .await?;
    Ok(Json(view(tenant_key(&state, tenant, id).await?)))
}

/// Deletes a TURN key: every credential issued under it ends with the next snapshot.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/realtime/turn/keys/{id}", tag = "realtime",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 204), (status = 404, body = super::ErrorBody)))]
pub async fn delete_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let key = tenant_key(&state, tenant, id).await?;
    if key.environment.is_some() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "binding_key",
            "the key belongs to an environment's realtime binding; remove the binding instead",
        ));
    }
    let entry = audit(
        &authed,
        org,
        tenant,
        "realtime.turn_key.delete",
        format!("turn-key:{id}"),
    )
    .before(serde_json::json!({ "name": key.name }));
    state.config.delete_turn_key(tenant, id, entry).await?;
    super::republish(&state, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The tenant's realtime usage per day (TURN keys; SFU apps with ADR-0155).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realtime/usage", tag = "realtime",
    params(("tenant" = Uuid, Path), UsageQuery), responses((status = 200, body = RealtimeUsage)))]
pub async fn usage(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<UsageQuery>,
) -> ApiResult<Json<RealtimeUsage>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
    let days = query.days.unwrap_or(30).clamp(1, 90);
    let since = (clock::now() - time::Duration::days(i64::from(days) - 1)).date();
    let since = format!(
        "{:04}-{:02}-{:02}",
        since.year(),
        u8::from(since.month()),
        since.day()
    );
    let days = state.config.realtime_usage(tenant, &since).await?;
    Ok(Json(RealtimeUsage { since, days }))
}

/// The tenant routes.
pub fn routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/realtime/turn/keys",
            get(keys).post(create_key),
        )
        .route(
            "/tenants/{tenant}/realtime/turn/keys/{id}",
            get(key).patch(update_key).delete(delete_key),
        )
        .route("/tenants/{tenant}/realtime/usage", get(usage))
}

/// The installation's TURN master, created on first use.
pub(crate) async fn master(state: &AppState) -> ApiResult<Vec<u8>> {
    let vault = state
        .vault
        .as_ref()
        .ok_or_else(|| ApiError::unavailable("the PKI is not configured"))?;
    let (id, sealed) = if let Some(found) = state.config.turn_master().await? {
        found
    } else {
        let mut master = [0u8; 32];
        let mut id = [0u8; 16];
        let rng = ring::rand::SystemRandom::new();
        ring::rand::SecureRandom::fill(&rng, &mut master)
            .and_then(|()| ring::rand::SecureRandom::fill(&rng, &mut id))
            .map_err(|_| ApiError::unavailable("no randomness"))?;
        let id: String = id.iter().fold(String::new(), |mut out, b| {
            let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{b:02x}"));
            out
        });
        let sealed = vault
            .seal(&format!("turn:{id}"), &master)
            .map_err(|e| ApiError::internal(&e))?;
        state.config.ensure_turn_master(&id, &sealed).await?
    };
    vault
        .open(&format!("turn:{id}"), &sealed)
        .map_err(|e| ApiError::internal(&e))
}

// ------------------------------------------------------------------ credentials API

/// Body of the credentials API.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(default)]
pub struct CredentialsInput {
    /// Seconds the credential is valid: 1–172800, default 86400.
    pub ttl: Option<i64>,
}

/// `generate-ice-servers`: the ICE servers to pass to `RTCPeerConnection`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct IceServers {
    #[serde(rename = "iceServers")]
    pub ice_servers: Vec<IceServer>,
}

/// `generate`: Cloudflare's older single-object form.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct IceServerSingle {
    #[serde(rename = "iceServers")]
    pub ice_servers: IceServer,
}

/// The key named in the path, if the bearer token is its token.
async fn bearer_key(state: &AppState, headers: &HeaderMap, id: &str) -> ApiResult<TurnKey> {
    let denied = || {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "invalid key token",
        )
    };
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(denied)?;
    let id: Uuid = id.parse().map_err(|_| denied())?;
    let key = state.config.turn_key(id).await?.ok_or_else(denied)?;
    // Hashes of 256-bit tokens: comparing them reveals nothing useful about the token.
    if auth::hash_token(token) != key.token_hash {
        return Err(denied());
    }
    Ok(key)
}

/// Issues a credential for `key` valid for `ttl` seconds.
pub(crate) async fn issue(
    state: &AppState,
    key: &TurnKey,
    ttl: Option<i64>,
) -> ApiResult<Vec<IceServer>> {
    let ttl = ttl.unwrap_or(86_400);
    let max = i64::try_from(opngw_core::turn::MAX_TTL_SECONDS).unwrap_or(i64::MAX);
    if !(1..=max).contains(&ttl) {
        return Err(ApiError::bad_request(format!(
            "ttl must be 1–{max} seconds"
        )));
    }
    let config = &state.realtime.config.turn;
    if config.hosts.is_empty() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "turn_not_configured",
            "no TURN hosts are configured ([realtime.turn] hosts)",
        ));
    }
    let master = master(state).await?;
    let expires = clock::now().unix_timestamp() + ttl;
    Ok(crate::realtime::ice_servers(config, &master, &key.id.to_string(), expires).1)
}

/// Cloudflare's `generate-ice-servers`.
#[utoipa::path(post, path = "/realtime/v1/turn/keys/{key}/credentials/generate-ice-servers",
    tag = "realtime", request_body = CredentialsInput, params(("key" = String, Path)),
    responses((status = 201, body = IceServers), (status = 401, body = super::ErrorBody)))]
pub async fn generate_ice_servers(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(id): Path<String>,
    super::realtime_sfu::SfuBody(input): super::realtime_sfu::SfuBody,
) -> ApiResult<(StatusCode, Json<IceServers>)> {
    let key = bearer_key(&state, &headers, &id).await?;
    let ttl = serde_json::from_value::<CredentialsInput>(input)
        .map_err(|_| ApiError::bad_request("ttl must be a number of seconds"))?
        .ttl;
    let ice_servers = issue(&state, &key, ttl).await?;
    Ok((StatusCode::CREATED, Json(IceServers { ice_servers })))
}

/// Cloudflare's older `generate`: one object with every URL.
#[utoipa::path(post, path = "/realtime/v1/turn/keys/{key}/credentials/generate",
    tag = "realtime", request_body = CredentialsInput, params(("key" = String, Path)),
    responses((status = 201, body = IceServerSingle), (status = 401, body = super::ErrorBody)))]
pub async fn generate(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(id): Path<String>,
    super::realtime_sfu::SfuBody(input): super::realtime_sfu::SfuBody,
) -> ApiResult<(StatusCode, Json<IceServerSingle>)> {
    let key = bearer_key(&state, &headers, &id).await?;
    let ttl = serde_json::from_value::<CredentialsInput>(input)
        .map_err(|_| ApiError::bad_request("ttl must be a number of seconds"))?
        .ttl;
    let servers = issue(&state, &key, ttl).await?;
    let mut merged = IceServer {
        urls: Vec::new(),
        username: None,
        credential: None,
    };
    for server in servers {
        merged.urls.extend(server.urls);
        if server.username.is_some() {
            merged.username = server.username;
            merged.credential = server.credential;
        }
    }
    Ok((
        StatusCode::CREATED,
        Json(IceServerSingle {
            ice_servers: merged,
        }),
    ))
}

/// Ends a credential before its TTL.
#[utoipa::path(post, path = "/realtime/v1/turn/keys/{key}/credentials/{username}/revoke",
    tag = "realtime", params(("key" = String, Path), ("username" = String, Path)),
    responses((status = 204), (status = 400, body = super::ErrorBody)))]
pub async fn revoke(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((id, username)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let key = bearer_key(&state, &headers, &id).await?;
    let (expires, uid) = opngw_core::turn::parse_username(&username)
        .filter(|(_, uid)| *uid == key.id.to_string())
        .ok_or_else(|| ApiError::bad_request("not a credential of this key"))?;
    let _ = uid;
    if expires > clock::now().unix_timestamp() {
        state
            .config
            .revoke_turn_credential(key.id, &username, expires)
            .await?;
        super::republish(&state, None).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// The credentials API without a session (the key's token authenticates).
pub fn public_router() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/realtime/v1/turn/keys/{key}/credentials/generate-ice-servers",
            post(generate_ice_servers),
        )
        .route(
            "/realtime/v1/turn/keys/{key}/credentials/generate",
            post(generate),
        )
        .route(
            "/realtime/v1/turn/keys/{key}/credentials/{username}/revoke",
            post(revoke),
        )
}
