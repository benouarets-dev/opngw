//! Management API tokens (PLAN §4.3, ADR-0034): personal tokens for the command line tool and
//! pipelines. A token is limited to one tenant and to scopes and acts with its owner's current
//! rights; it never reaches account, member or SSO endpoints.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::auth::{self, Token};
use crate::clock;
use crate::domain::{Actor, Scope, Surface, TokenGrant, TokenScope};
use crate::store::ManagementToken;

/// Prefix of every management token (lets secret scanners recognize them).
const PREFIX: &str = "opngw_pat_";
/// Tokens per user.
const MAX_TOKENS: usize = 50;
/// Longest lifetime in days.
const MAX_DAYS: i64 = 365;

/// A management token (the secret is only shown once, on creation).
#[derive(Debug, Serialize, ToSchema)]
pub struct TokenInfo {
    /// Id.
    pub id: Uuid,
    /// Label.
    pub name: String,
    /// The only tenant the token works for.
    pub tenant_id: Uuid,
    /// The tenant's organization (its registry, ADR-0077); only in `GET /token`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<Uuid>,
    /// `config:read`, `config:write`, `config:deploy`, `audit:read`, `people:read`,
    /// `people:manage`, `registry:pull`, `registry:push`.
    pub scopes: Vec<TokenScope>,
    /// Creation time.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Expiry.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// Last request made with it.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
    /// The token no longer works.
    pub expired: bool,
}

impl From<ManagementToken> for TokenInfo {
    fn from(t: ManagementToken) -> Self {
        Self {
            id: t.id,
            name: t.name,
            tenant_id: t.tenant_id,
            organization_id: None,
            scopes: t.scopes,
            created_at: t.created_at,
            expires_at: t.expires_at,
            last_used_at: t.last_used_at,
            expired: t.expires_at <= clock::now(),
        }
    }
}

/// A token to create.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TokenInput {
    /// Label, e.g. `deploy pipeline`.
    pub name: String,
    /// Tenant the token works for.
    pub tenant_id: Uuid,
    /// Scopes; each needs the matching permission of the creating user in the tenant.
    pub scopes: Vec<TokenScope>,
    /// Lifetime in days (1–365).
    pub expires_in_days: i64,
}

/// A created token; `secret` is shown exactly once.
#[derive(Debug, Serialize, ToSchema)]
pub struct TokenCreated {
    /// The token.
    pub token: TokenInfo,
    /// `opngw_pat_…`, sent as `Authorization: Bearer …`.
    pub secret: String,
}

/// Paths a token reaches: its tenant's endpoints except members and SSO (also in Cloudflare's
/// form `/client/v4/accounts/<tenant>/…` and R2 SQL's `/api/v1/accounts/<tenant>/…`), `/token`,
/// and the registry of the tenant's organization (repositories, tags, deletion; the scopes
/// decide).
fn reachable(path: &str, tenant: Uuid, org: Uuid) -> bool {
    let path = path.strip_prefix("/api/v1").unwrap_or(path);
    // Cloudflare's paths of the tenant (`/client/v4/accounts/<tenant>/…`: Stream, Analytics
    // Engine, Pipelines, R2 Data Catalog; `/api/v1/accounts/<tenant>/…`: R2 SQL's host), as
    // Wrangler and Cloudflare's SDKs call them with a token.
    let path = path
        .strip_prefix("/client/v4/accounts/")
        .or_else(|| path.strip_prefix("/accounts/"))
        .map_or_else(|| path.to_owned(), |rest| format!("/tenants/{rest}"));
    let path = path.as_str();
    if path == "/token" {
        return true;
    }
    if let Some(rest) = path
        .strip_prefix("/organizations/")
        .and_then(|rest| rest.strip_prefix(org.to_string().as_str()))
    {
        return rest
            .strip_prefix("/registry/")
            .is_some_and(|r| matches!(r, "repositories" | "tags" | "manifests"));
    }
    let tenant = tenant.to_string();
    match path
        .strip_prefix("/tenants/")
        .and_then(|rest| rest.strip_prefix(tenant.as_str()))
    {
        Some("") => true,
        Some(rest) => rest
            .strip_prefix('/')
            .is_some_and(|rest| !matches!(rest.split('/').next(), Some("members" | "idp"))),
        None => false,
    }
}

/// The owner of a management token, limited by the token's tenant and scopes; `None` if the
/// tenant or the owner no longer exist.
pub(crate) async fn token_actor(
    state: &AppStateRef,
    token: &ManagementToken,
) -> ApiResult<Option<Actor>> {
    let Some(tenant) = state.store.tenant(token.tenant_id).await? else {
        return Ok(None);
    };
    let Some((user, orgs, tenants)) = state.store.user_with_memberships(token.user_id).await?
    else {
        return Ok(None);
    };
    Ok(Some(Actor {
        platform: false,
        user,
        orgs,
        tenants,
        grant: Some(TokenGrant {
            token: token.id,
            org: tenant.organization_id,
            tenant: tenant.id,
            scopes: token.scopes.clone(),
            github: None,
            directory: None,
        }),
    }))
}

/// A management token by its secret, if it exists and has not expired; records its use.
pub(crate) async fn valid_token(
    state: &AppStateRef,
    secret: &str,
) -> ApiResult<Option<ManagementToken>> {
    if !secret.starts_with(PREFIX) {
        return Ok(None);
    }
    let Some(token) = state
        .store
        .management_token(&auth::hash_token(secret))
        .await?
    else {
        return Ok(None);
    };
    let now = clock::now();
    if token.expires_at <= now {
        return Ok(None);
    }
    if token
        .last_used_at
        .is_none_or(|at| now - at > Duration::minutes(1))
    {
        state.store.touch_management_token(token.id, now).await?;
    }
    Ok(Some(token))
}

/// Resolves a bearer token to its owner, limited by the token's tenant and scopes.
pub(super) async fn authenticate(
    state: &AppStateRef,
    path: &str,
    secret: &str,
) -> ApiResult<Authed> {
    // The platform console is private; tokens only work on the public API.
    if state.surface != Surface::Tenant || !secret.starts_with(PREFIX) {
        return Err(ApiError::unauthorized());
    }
    let token = valid_token(state, secret)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    let actor = token_actor(state, &token)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    let org = actor.grant.as_ref().map_or_else(Uuid::nil, |g| g.org);
    if !reachable(path, token.tenant_id, org) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "token_scope",
            "management tokens only reach the configuration of their tenant",
        ));
    }
    Ok(Authed {
        actor,
        token_hash: token.token_hash,
        app_login: None,
        via: super::Via::Token,
    })
}

/// The current user's management tokens, newest first.
#[utoipa::path(get, path = "/api/v1/me/tokens", tag = "account",
    responses((status = 200, body = Vec<TokenInfo>)))]
pub async fn list(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<Vec<TokenInfo>>> {
    let tokens = state.store.management_tokens(authed.actor.user.id).await?;
    Ok(Json(tokens.into_iter().map(TokenInfo::from).collect()))
}

/// Creates a management token; the secret is returned once.
#[utoipa::path(post, path = "/api/v1/me/tokens", tag = "account", request_body = TokenInput,
    responses((status = 201, body = TokenCreated), (status = 403, body = super::ErrorBody)))]
pub async fn create(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<TokenInput>,
) -> ApiResult<Response> {
    let name = input.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::bad_request("name must have 1–100 characters"));
    }
    if !(1..=MAX_DAYS).contains(&input.expires_in_days) {
        return Err(ApiError::bad_request(format!(
            "expires_in_days must be between 1 and {MAX_DAYS}"
        )));
    }
    let mut scopes = Vec::new();
    for scope in input.scopes {
        if !scopes.contains(&scope) {
            scopes.push(scope);
        }
    }
    if scopes.is_empty() {
        return Err(ApiError::bad_request("a token needs at least one scope"));
    }
    let tenant = state
        .store
        .tenant(input.tenant_id)
        .await?
        .filter(|t| authed.actor.sees_org(t.organization_id))
        .ok_or_else(ApiError::not_found)?;
    let scope = Scope::Tenant {
        org: tenant.organization_id,
        tenant: tenant.id,
    };
    // A token never grants more than its owner holds.
    let registry = authed.actor.registry_rights(tenant.organization_id);
    if let Some(missing) = scopes.iter().find(|s| match (s, s.permission()) {
        (_, Some(permission)) => !authed.actor.can(permission, scope),
        (TokenScope::RegistryPush, None) => !registry.push,
        (_, None) => !registry.pull,
    }) {
        let missing = serde_json::to_value(missing).unwrap_or_default();
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            format!("you do not hold {missing} in this tenant"),
        ));
    }
    let user = authed.actor.user.id;
    if state.store.management_tokens(user).await?.len() >= MAX_TOKENS {
        return Err(ApiError::bad_request("too many tokens"));
    }
    let secret = format!("{PREFIX}{}", Token::generate().secret);
    let now = clock::now();
    let token = ManagementToken {
        id: Uuid::now_v7(),
        token_hash: auth::hash_token(&secret),
        user_id: user,
        tenant_id: tenant.id,
        name,
        scopes,
        created_at: now,
        expires_at: now + Duration::days(input.expires_in_days),
        last_used_at: None,
    };
    let entry = AuditEntry::new(Some(user), "token.create", format!("token:{}", token.id))
        .org(tenant.organization_id)
        .tenant(tenant.id)
        .after(
            serde_json::json!({ "name": token.name, "scopes": token.scopes,
            "expires_at": clock::format(token.expires_at) }),
        );
    state.store.create_management_token(&token, entry).await?;
    Ok((
        StatusCode::CREATED,
        Json(TokenCreated {
            token: token.into(),
            secret,
        }),
    )
        .into_response())
}

/// Revokes one of the current user's management tokens.
#[utoipa::path(delete, path = "/api/v1/me/tokens/{id}", tag = "account",
    params(("id" = Uuid, Path)), responses((status = 204)))]
pub async fn revoke(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let user = authed.actor.user.id;
    let entry = AuditEntry::new(Some(user), "token.revoke", format!("token:{id}"));
    state.store.delete_management_token(user, id, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The token of this request: its tenant, scopes and expiry (for the command line tool).
#[utoipa::path(get, path = "/api/v1/token", tag = "account",
    responses((status = 200, body = TokenInfo), (status = 404, body = super::ErrorBody)))]
pub async fn current(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<TokenInfo>> {
    let grant = authed
        .actor
        .grant
        .as_ref()
        .ok_or_else(ApiError::not_found)?;
    let token = state
        .store
        .management_tokens(authed.actor.user.id)
        .await?
        .into_iter()
        .find(|t| t.id == grant.token)
        .ok_or_else(ApiError::not_found)?;
    let mut info = TokenInfo::from(token);
    info.organization_id = Some(grant.org);
    Ok(Json(info))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_reach_their_tenant_only() {
        let tenant = Uuid::now_v7();
        let other = Uuid::now_v7();
        let org = Uuid::now_v7();
        for (path, ok) in [
            (format!("/organizations/{org}/registry/repositories"), true),
            (format!("/api/v1/organizations/{org}/registry/tags"), true),
            (format!("/organizations/{org}/registry/manifests"), true),
            (format!("/organizations/{org}/members"), false),
            (format!("/organizations/{org}"), false),
            (format!("/organizations/{other}/registry/tags"), false),
            (format!("/api/v1/tenants/{tenant}/config"), true),
            (format!("/tenants/{tenant}/deployments"), true),
            (format!("/api/v1/tenants/{tenant}"), true),
            ("/api/v1/token".to_owned(), true),
            (format!("/api/v1/tenants/{tenant}/members"), false),
            (format!("/api/v1/tenants/{tenant}/idp/bind"), false),
            (format!("/api/v1/tenants/{other}/config"), false),
            (format!("/api/v1/tenants/{tenant}x/config"), false),
            ("/api/v1/me/tokens".to_owned(), false),
            ("/api/v1/me".to_owned(), false),
            ("/api/v1/organizations".to_owned(), false),
            (
                format!("/client/v4/accounts/{tenant}/pipelines/v1/streams"),
                true,
            ),
            (format!("/client/v4/accounts/{tenant}/stream"), true),
            (format!("/client/v4/accounts/{other}/stream"), false),
            (format!("/client/v4/accounts/{tenant}/members"), false),
            (format!("/api/v1/accounts/{tenant}/r2-sql/query/lake"), true),
            (format!("/api/v1/accounts/{other}/r2-sql/query/lake"), false),
        ] {
            assert_eq!(reachable(&path, tenant, org), ok, "{path}");
        }
    }
}
