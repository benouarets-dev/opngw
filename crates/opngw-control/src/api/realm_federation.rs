use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde::Deserialize;
use utoipa::ToSchema;
use uuid::Uuid;

use super::realms::{entry, find, find_user, user_entry};
use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::domain::Permission;
use crate::realm::Realm;
use crate::realm::federation::{Link, Provider};

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/realms/{realm}/providers",
            get(list).post(create),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/providers/{provider}",
            delete(remove),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/users/{user}/providers",
            get(links),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/users/{user}/providers/{provider}",
            delete(unlink).put(link),
        )
}

pub(super) fn allowed(state: &AppState, realm: &Realm, value: &str) -> bool {
    url::Url::parse(value).is_ok_and(|url| {
        let no_parameters = url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none();
        let local = state.login.allow_localhost
            && realm.issuer.starts_with("http://localhost")
            && url.scheme() == "http"
            && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        let trusted = url.scheme() == "https"
            && url.port().is_none()
            && url.host_str().is_some_and(|host| {
                state
                    .login
                    .oidc_upstream_hosts
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(host))
            });
        no_parameters && (local || trusted)
    })
}

/// Provider client registration.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProviderInput {
    name: String,
    issuer: String,
    client_id: String,
    /// Optional secret. It is encrypted and never returned.
    client_secret: Option<String>,
    #[serde(default)]
    sign_up: bool,
}

/// Lists this directory's upstream OIDC providers.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realms/{realm}/providers", tag = "user directories",
    params(("tenant" = Uuid, Path), ("realm" = Uuid, Path)), responses((status = 200, body = Vec<Provider>)))]
pub async fn list(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<Vec<Provider>>> {
    let (_, realm) = find(&state, &authed, tenant, realm, Some(Permission::ConfigRead)).await?;
    Ok(Json(state.realm_federation.providers(realm.id).await?))
}

/// Registers an upstream OIDC provider and seals its client secret.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/realms/{realm}/providers", tag = "user directories",
    params(("tenant" = Uuid, Path), ("realm" = Uuid, Path)), request_body = ProviderInput,
    responses((status = 201, body = Provider)))]
pub async fn create(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm)): Path<(Uuid, Uuid)>,
    Json(input): Json<ProviderInput>,
) -> ApiResult<(StatusCode, Json<Provider>)> {
    let (org, realm) = find(
        &state,
        &authed,
        tenant,
        realm,
        Some(Permission::MembersManage),
    )
    .await?;
    let name = input.name.trim();
    if name.is_empty()
        || name.chars().count() > 60
        || name.chars().any(char::is_control)
        || input.client_id.is_empty()
        || input.client_id.len() > 255
        || input.client_id.chars().any(char::is_control)
        || input
            .client_secret
            .as_ref()
            .is_some_and(|secret| secret.is_empty() || secret.len() > 2048)
        || input.issuer.len() > 1024
        || !allowed(&state, &realm, &input.issuer)
    {
        return Err(ApiError::bad_request(
            "invalid provider or issuer authority is not approved",
        ));
    }
    let provider = Provider {
        id: Uuid::now_v7(),
        name: name.to_owned(),
        issuer: input.issuer,
        client_id: input.client_id,
        sign_up: input.sign_up,
    };
    let sealed = input
        .client_secret
        .map(|secret| {
            let vault = state
                .vault
                .as_ref()
                .ok_or_else(|| ApiError::bad_request("enable the secret vault"))?;
            Ok::<_, ApiError>(vault.seal(&secret_context(provider.id), secret.as_bytes())?)
        })
        .transpose()?;
    let audit = entry(&authed, org, tenant, "realm.provider_create", realm.id).after(&provider);
    state
        .realm_federation
        .create_provider(realm.id, &provider, sealed.as_deref(), audit)
        .await?;
    Ok((StatusCode::CREATED, Json(provider)))
}

pub(super) fn secret_context(provider: Uuid) -> String {
    format!("realm-provider:{provider}")
}

/// Removes a provider from the sign-in page and ends its users' federated sessions.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/realms/{realm}/providers/{provider}", tag = "user directories",
    params(("tenant" = Uuid, Path), ("realm" = Uuid, Path), ("provider" = Uuid, Path)), responses((status = 204)))]
pub async fn remove(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, provider)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, realm) = find(
        &state,
        &authed,
        tenant,
        realm,
        Some(Permission::MembersManage),
    )
    .await?;
    let audit = entry(&authed, org, tenant, "realm.provider_delete", realm.id)
        .before(serde_json::json!({ "provider": provider }));
    state
        .realm_federation
        .delete_provider(realm.id, provider, audit)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Lists external identities linked to a person.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realms/{realm}/users/{user}/providers", tag = "user directories",
    params(("tenant" = Uuid, Path), ("realm" = Uuid, Path), ("user" = Uuid, Path)), responses((status = 200, body = Vec<Link>)))]
pub async fn links(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, user)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<Json<Vec<Link>>> {
    let (_, realm, user) = find_user(
        &state,
        &authed,
        tenant,
        realm,
        user,
        Permission::MembersManage,
    )
    .await?;
    Ok(Json(
        state
            .realm_federation
            .federation_links(realm.id, user.id)
            .await?,
    ))
}

/// Stable upstream subject confirmed by the administrator.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LinkInput {
    subject: String,
}

/// Associ­ates an upstream subject without guessing from an e-mail address.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/realms/{realm}/users/{user}/providers/{provider}", tag = "user directories",
    params(("tenant" = Uuid, Path), ("realm" = Uuid, Path), ("user" = Uuid, Path), ("provider" = Uuid, Path)),
    request_body = LinkInput, responses((status = 204)))]
pub async fn link(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, user, provider)): Path<(Uuid, Uuid, Uuid, Uuid)>,
    Json(input): Json<LinkInput>,
) -> ApiResult<StatusCode> {
    let (org, realm, user) = find_user(
        &state,
        &authed,
        tenant,
        realm,
        user,
        Permission::MembersManage,
    )
    .await?;
    if !valid_subject(&input.subject) {
        return Err(ApiError::bad_request(
            "external subject must have 1–255 characters",
        ));
    }
    if state
        .realm_federation
        .provider(realm.id, provider)
        .await?
        .is_none()
    {
        return Err(ApiError::not_found());
    }
    let audit = user_entry(&authed, org, tenant, "realm.user_provider_link", user.id)
        .after(serde_json::json!({ "provider": provider }));
    state
        .realm_federation
        .link_federation(
            realm.id,
            user.id,
            &Link {
                provider,
                subject: input.subject,
            },
            audit,
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) fn valid_subject(subject: &str) -> bool {
    !subject.is_empty() && subject.len() <= 255 && !subject.chars().any(char::is_control)
}

/// Unlinks an external identity.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/realms/{realm}/users/{user}/providers/{provider}", tag = "user directories",
    params(("tenant" = Uuid, Path), ("realm" = Uuid, Path), ("user" = Uuid, Path), ("provider" = Uuid, Path)),
    responses((status = 204)))]
pub async fn unlink(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, user, provider)): Path<(Uuid, Uuid, Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, realm, user) = find_user(
        &state,
        &authed,
        tenant,
        realm,
        user,
        Permission::MembersManage,
    )
    .await?;
    let audit = user_entry(&authed, org, tenant, "realm.user_provider_unlink", user.id)
        .before(serde_json::json!({ "provider": provider }));
    state
        .realm_federation
        .unlink_federation(realm.id, user.id, provider, audit)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
