//! "Connect GitHub" (M18, ADR-0059): the platform creates one GitHub App from a manifest; tenants
//! install it and bind the installation after GitHub confirms that the installing person can
//! access it; pushes to a connected branch deploy.

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::domain::{Permission, Scope};
use crate::github::GitHub;
use crate::store::{GitHubApp, GitHubInstallation, StoreError};

/// Largest webhook payload accepted (GitHub sends at most 25 MB; pushes are far smaller).
const MAX_WEBHOOK_BYTES: usize = 5 * 1024 * 1024;

pub(super) fn platform_routes() -> Router<AppStateRef> {
    Router::new()
        .route("/platform/github", get(app).delete(delete_app))
        .route("/platform/github/manifest", post(manifest))
        .route("/platform/github/conversion", post(conversion))
}

pub(super) fn tenant_routes() -> Router<AppStateRef> {
    Router::new()
        .route("/tenants/{tenant}/github", get(connection))
        .route("/tenants/{tenant}/github/installations", post(bind))
        .route(
            "/tenants/{tenant}/github/installations/{id}",
            delete(unbind),
        )
        .route("/tenants/{tenant}/github/repositories", get(repositories))
}

/// Webhook deliveries from GitHub (no session; the signature authenticates them).
pub(super) fn webhook_router() -> Router<AppStateRef> {
    Router::new()
        .route("/api/v1/github/webhook", post(webhook))
        .layer(DefaultBodyLimit::max(MAX_WEBHOOK_BYTES))
}

/// The GitHub client of this installation.
pub(crate) fn client(state: &AppStateRef) -> GitHub {
    state.hosting_config.as_ref().map_or_else(
        || GitHub::new("https://api.github.com"),
        |h| GitHub::with_web(&h.github_api, &h.github_web),
    )
}

fn vault(state: &AppStateRef) -> ApiResult<&opngw_pki::vault::Vault> {
    state
        .vault
        .as_deref()
        .ok_or_else(|| ApiError::unavailable("the vault is not configured"))
}

fn open(vault: &opngw_pki::vault::Vault, context: &str, sealed: &[u8]) -> ApiResult<String> {
    let bytes = vault
        .open(context, sealed)
        .map_err(|e| ApiError::internal(&e))?;
    String::from_utf8(bytes).map_err(|_| ApiError::internal(&"sealed GitHub value is not text"))
}

async fn configured_app(state: &AppStateRef) -> ApiResult<GitHubApp> {
    state.github.github_app().await?.ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "github_not_configured",
            "GitHub is not connected to this installation yet (platform console → GitHub)",
        )
    })
}

/// A token for an installation, signed in as the installation's app.
///
/// # Errors
///
/// No app, no vault, or GitHub refuses.
pub(crate) async fn installation_token(
    state: &AppStateRef,
    installation: i64,
) -> Result<String, String> {
    let vault = state
        .vault
        .as_deref()
        .ok_or("the vault is not configured")?;
    crate::github::app_installation_token(
        state.github.as_ref(),
        vault,
        &client(state),
        installation,
    )
    .await
}

/// The GitHub App of the installation.
#[derive(Debug, Serialize, ToSchema)]
pub struct GitHubAppView {
    pub configured: bool,
    pub app_id: Option<i64>,
    pub slug: Option<String>,
    pub html_url: Option<String>,
    pub created_at: Option<String>,
}

/// Status of the GitHub App.
#[utoipa::path(get, path = "/api/v1/platform/github", tag = "platform",
    responses((status = 200, body = GitHubAppView)))]
pub async fn app(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<GitHubAppView>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let app = state.github.github_app().await?;
    Ok(Json(GitHubAppView {
        configured: app.is_some(),
        app_id: app.as_ref().map(|a| a.app_id),
        slug: app.as_ref().map(|a| a.slug.clone()),
        html_url: app.as_ref().map(|a| a.html_url.clone()),
        created_at: app.map(|a| crate::clock::format(a.created_at)),
    }))
}

/// What the platform console posts to GitHub to create the app.
#[derive(Debug, Serialize, ToSchema)]
pub struct ManifestView {
    /// Form action, e.g. `https://github.com/settings/apps/new`.
    pub url: String,
    /// The app manifest (JSON text for the form field `manifest`).
    pub manifest: String,
}

/// The manifest of the GitHub App for this installation: read access to contents, push events,
/// webhook and setup pages on the tenant console.
#[utoipa::path(post, path = "/api/v1/platform/github/manifest", tag = "platform",
    responses((status = 200, body = ManifestView)))]
pub async fn manifest(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<ManifestView>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let tenant = state.tenant_origin.trim_end_matches('/');
    let platform = state.origin.trim_end_matches('/');
    let host = url::Url::parse(tenant)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| "opngw".into());
    let manifest = serde_json::json!({
        "name": format!("opngw {host}").chars().take(34).collect::<String>(),
        "url": tenant,
        "hook_attributes": { "url": format!("{tenant}/api/github/webhook"), "active": true },
        "redirect_url": format!("{platform}/github/created"),
        "callback_urls": [format!("{tenant}/github/setup")],
        "setup_url": format!("{tenant}/github/setup"),
        "setup_on_update": true,
        "request_oauth_on_install": true,
        "public": true,
        "default_permissions": { "contents": "read", "metadata": "read" },
        "default_events": ["push"],
    });
    let web = state
        .hosting_config
        .as_ref()
        .map_or("https://github.com", |h| h.github_web.as_str());
    Ok(Json(ManifestView {
        url: format!("{}/settings/apps/new", web.trim_end_matches('/')),
        manifest: manifest.to_string(),
    }))
}

/// The code GitHub returned after creating the app.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConversionInput {
    pub code: String,
}

/// Finishes creating the app: exchanges the code for its credentials and seals them.
#[utoipa::path(post, path = "/api/v1/platform/github/conversion", tag = "platform",
    request_body = ConversionInput, responses((status = 200, body = GitHubAppView)))]
pub async fn conversion(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<ConversionInput>,
) -> ApiResult<Json<GitHubAppView>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let vault = vault(&state)?;
    let credentials = client(&state)
        .convert_manifest(&input.code)
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "github_unreachable", e))?;
    let seal = |context: &str, value: &str| {
        vault
            .seal(context, value.as_bytes())
            .map_err(|e| ApiError::internal(&e))
    };
    let app = GitHubApp {
        app_id: credentials.id,
        slug: credentials.slug.clone(),
        html_url: credentials.html_url.clone(),
        client_id: credentials.client_id.clone(),
        sealed_client_secret: seal("github-app:client-secret", &credentials.client_secret)?,
        sealed_private_key: seal("github-app:private-key", &credentials.pem)?,
        sealed_webhook_secret: seal("github-app:webhook-secret", &credentials.webhook_secret)?,
        created_at: crate::clock::now(),
    };
    let entry = AuditEntry::new(Some(authed.actor.user.id), "github.app.create", "github")
        .after(serde_json::json!({ "app_id": app.app_id, "slug": app.slug }));
    state.github.set_github_app(&app, entry).await?;
    Ok(Json(GitHubAppView {
        configured: true,
        app_id: Some(app.app_id),
        slug: Some(app.slug),
        html_url: Some(app.html_url),
        created_at: Some(crate::clock::format(app.created_at)),
    }))
}

/// Disconnects GitHub: removes the app's credentials and every installation binding (the app
/// itself stays on GitHub until deleted there).
#[utoipa::path(delete, path = "/api/v1/platform/github", tag = "platform",
    responses((status = 204)))]
pub async fn delete_app(State(state): State<AppStateRef>, authed: Authed) -> ApiResult<StatusCode> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let entry = AuditEntry::new(Some(authed.actor.user.id), "github.app.delete", "github");
    state.github.delete_github_app(entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// An installation of the app bound to the tenant.
#[derive(Debug, Serialize, ToSchema)]
pub struct InstallationView {
    pub installation_id: i64,
    pub account: String,
    pub created_at: String,
}

/// GitHub for a tenant: where to install the app, and the bound installations.
#[derive(Debug, Serialize, ToSchema)]
pub struct ConnectionView {
    /// `None` while the platform has not created the app.
    pub install_url: Option<String>,
    pub slug: Option<String>,
    pub installations: Vec<InstallationView>,
}

/// The tenant's GitHub connection.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/github", tag = "applications",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = ConnectionView)))]
pub async fn connection(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<ConnectionView>> {
    tenant_scope(&state, &authed, tenant).await?;
    let app = state.github.github_app().await?;
    let installations = state.github.github_installations(tenant).await?;
    Ok(Json(ConnectionView {
        // The tenant comes back as `state`, so the setup page knows where to bind.
        install_url: app
            .as_ref()
            .map(|a| format!("{}/installations/new?state={tenant}", a.html_url)),
        slug: app.map(|a| a.slug),
        installations: installations
            .into_iter()
            .map(|i| InstallationView {
                installation_id: i.installation_id,
                account: i.account,
                created_at: crate::clock::format(i.created_at),
            })
            .collect(),
    }))
}

/// What GitHub's setup redirect brings back.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BindInput {
    pub installation_id: i64,
    /// OAuth code of the installing person (the app asks for it during installation).
    pub code: String,
}

/// Binds an installation to the tenant, after GitHub confirms that the person who just
/// installed it can access it (an installation id alone could be guessed).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/github/installations", tag = "applications",
    params(("tenant" = Uuid, Path)), request_body = BindInput,
    responses((status = 201, body = InstallationView)))]
pub async fn bind(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<BindInput>,
) -> ApiResult<(StatusCode, Json<InstallationView>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let app = configured_app(&state).await?;
    let secret = open(
        vault(&state)?,
        "github-app:client-secret",
        &app.sealed_client_secret,
    )?;
    let github = client(&state);
    let unreachable = |e: String| ApiError::new(StatusCode::BAD_GATEWAY, "github_unreachable", e);
    let user = github
        .user_token(&app.client_id, &secret, &input.code)
        .await
        .map_err(unreachable)?;
    let account = github
        .user_installations(&user)
        .await
        .map_err(unreachable)?
        .into_iter()
        .find(|(id, _)| *id == input.installation_id)
        .map(|(_, account)| account)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::FORBIDDEN,
                "installation_not_accessible",
                "GitHub does not confirm that you can access this installation",
            )
        })?;
    let installation = GitHubInstallation {
        installation_id: input.installation_id,
        tenant_id: tenant,
        account,
        created_at: crate::clock::now(),
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "github.installation.bind",
        "github".into(),
    )
    .after(serde_json::json!({
        "installation_id": installation.installation_id,
        "account": installation.account,
    }));
    match state
        .github
        .bind_github_installation(&installation, entry)
        .await
    {
        Err(StoreError::Conflict) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "installation_taken",
            "this installation is connected to another tenant",
        )),
        other => other.map_err(ApiError::from),
    }?;
    Ok((
        StatusCode::CREATED,
        Json(InstallationView {
            installation_id: installation.installation_id,
            account: installation.account,
            created_at: crate::clock::format(installation.created_at),
        }),
    ))
}

/// Removes the binding (the app stays installed on GitHub).
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/github/installations/{id}",
    tag = "applications", params(("tenant" = Uuid, Path), ("id" = i64, Path)),
    responses((status = 204)))]
pub async fn unbind(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, i64)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "github.installation.unbind",
        "github".into(),
    )
    .before(serde_json::json!({ "installation_id": id }));
    state
        .github
        .unbind_github_installation(id, Some(tenant), entry)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A repository with the installation that reads it.
#[derive(Debug, Serialize, ToSchema)]
pub struct RepositoryView {
    pub installation_id: i64,
    #[serde(flatten)]
    pub repository: crate::github::InstalledRepository,
}

/// Repositories of the tenant's installations (for the repository picker).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/github/repositories", tag = "applications",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = [RepositoryView])))]
pub async fn repositories(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Vec<RepositoryView>>> {
    tenant_scope(&state, &authed, tenant).await?;
    let mut list = Vec::new();
    for installation in state.github.github_installations(tenant).await? {
        let id = installation.installation_id;
        let token = installation_token(&state, id)
            .await
            .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "github_unreachable", e))?;
        let repositories = client(&state)
            .installation_repositories(&token)
            .await
            .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "github_unreachable", e))?;
        list.extend(repositories.into_iter().map(|repository| RepositoryView {
            installation_id: id,
            repository,
        }));
    }
    list.sort_by(|a, b| a.repository.full_name.cmp(&b.repository.full_name));
    Ok(Json(list))
}

/// A push or installation event from GitHub. Pushes to the branch of a source with automatic
/// deployment start a deployment of the matching environment; a deleted installation is
/// unbound. Answers 401 for a missing or wrong signature.
pub async fn webhook(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<StatusCode> {
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    };
    let Some(app) = state.github.github_app().await? else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "no GitHub App",
        ));
    };
    let secret = open(
        vault(&state)?,
        "github-app:webhook-secret",
        &app.sealed_webhook_secret,
    )?;
    if !crate::github::webhook_signature_valid(
        secret.as_bytes(),
        &body,
        header("x-hub-signature-256"),
    ) {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_signature",
            "invalid webhook signature",
        ));
    }
    let event: serde_json::Value =
        serde_json::from_slice(&body).map_err(|_| ApiError::bad_request("invalid payload"))?;
    match header("x-github-event") {
        "push" => {
            let branch = event["ref"]
                .as_str()
                .and_then(|r| r.strip_prefix("refs/heads/"))
                .unwrap_or_default();
            let repository = event["repository"]["html_url"].as_str().unwrap_or_default();
            let deleted = event["deleted"].as_bool().unwrap_or(false);
            if !branch.is_empty() && !repository.is_empty() && !deleted {
                let delivery = header("x-github-delivery")
                    .chars()
                    .take(64)
                    .collect::<String>();
                super::hosting::deploy_push(&state, repository, branch, &delivery).await?;
            }
        }
        "installation" if event["action"] == "deleted" => {
            if let Some(id) = event["installation"]["id"].as_i64() {
                let entry = AuditEntry::new(None, "github.installation.unbind", "github")
                    .after(serde_json::json!({ "installation_id": id, "by": "github" }));
                match state
                    .github
                    .unbind_github_installation(id, None, entry)
                    .await
                {
                    Ok(()) | Err(StoreError::NotFound) => {}
                    Err(err) => return Err(err.into()),
                }
            }
        }
        _ => {}
    }
    Ok(StatusCode::NO_CONTENT)
}
