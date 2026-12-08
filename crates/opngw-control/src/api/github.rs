//! "Connect GitHub" (M18, ADR-0059, ADR-0084): the platform creates one GitHub App, owned by a
//! GitHub organization, from a manifest. Organization owners and admins connect installations for
//! every tenant of their organization; each person can connect their own installations for the
//! tenants they work in. A connection needs GitHub's confirmation that the installing person can
//! access the installation; pushes to a connected branch deploy.

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::tenant_scope;
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::domain::{Permission, Scope};
use crate::github::GitHub;
use crate::store::{GitHubApp, GitHubInstallation, InstallationOwner, StoreError};

/// Largest webhook payload accepted (GitHub sends at most 25 MB; pushes are far smaller).
const MAX_WEBHOOK_BYTES: usize = 5 * 1024 * 1024;

pub(super) fn platform_routes() -> Router<AppStateRef> {
    Router::new()
        .route("/platform/github", get(app).delete(delete_app))
        .route("/platform/github/manifest", post(manifest))
        .route("/platform/github/conversion", post(conversion))
}

/// Routes of the tenant console: the tenant's view, the organization's and the person's
/// connections.
pub(super) fn tenant_routes() -> Router<AppStateRef> {
    Router::new()
        .route("/tenants/{tenant}/github", get(connection))
        .route("/tenants/{tenant}/github/repositories", get(repositories))
        .route("/organizations/{org}/github", get(organization))
        .route(
            "/organizations/{org}/github/installations",
            post(bind_organization),
        )
        .route(
            "/organizations/{org}/github/installations/{id}",
            delete(unbind_organization),
        )
        .route("/me/github", get(personal))
        .route("/me/github/installations", post(bind_personal))
        .route("/me/github/installations/{id}", delete(unbind_personal))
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

/// The GitHub organization that will own the app.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GitHubManifestInput {
    /// Login of the GitHub organization, e.g. `acme` (an organization owns the app, so it does
    /// not depend on one person's account).
    pub organization: String,
}

/// What the platform console posts to GitHub to create the app.
#[derive(Debug, Serialize, ToSchema)]
pub struct ManifestView {
    /// Form action, e.g. `https://github.com/organizations/acme/settings/apps/new`.
    pub url: String,
    /// The app manifest (JSON text for the form field `manifest`).
    pub manifest: String,
}

/// Whether `login` is a valid GitHub account login: 1 to 39 letters, digits or single hyphens,
/// neither first nor last.
#[must_use]
pub fn valid_login(login: &str) -> bool {
    (1..=39).contains(&login.len())
        && login
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !login.starts_with('-')
        && !login.ends_with('-')
        && !login.contains("--")
}

/// The manifest of the GitHub App for this installation (read access to contents, push events,
/// webhook and setup pages on the tenant console) and the form action that creates it under the
/// given GitHub organization.
#[utoipa::path(post, path = "/api/v1/platform/github/manifest", tag = "platform",
    request_body = GitHubManifestInput, responses((status = 200, body = ManifestView)))]
pub async fn manifest(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<GitHubManifestInput>,
) -> ApiResult<Json<ManifestView>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let organization = input.organization.trim();
    if !valid_login(organization) {
        return Err(ApiError::bad_request(
            "organization: a GitHub organization login (letters, digits and single hyphens, at \
             most 39 characters)",
        ));
    }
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
        "default_permissions": { "contents": "read", "metadata": "read", "pull_requests": "read" },
        "default_events": ["push", "pull_request"],
    });
    let web = state
        .hosting_config
        .as_ref()
        .map_or("https://github.com", |h| h.github_web.as_str());
    Ok(Json(ManifestView {
        url: format!(
            "{}/organizations/{organization}/settings/apps/new",
            web.trim_end_matches('/')
        ),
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

/// An installation connected to an organization or a person.
#[derive(Debug, Serialize, ToSchema)]
pub struct InstallationView {
    pub installation_id: i64,
    /// GitHub account (user or organization) the app is installed on.
    pub account: String,
    pub created_at: String,
    /// Application sources (in any tenant) that read through this installation.
    pub sources: i64,
}

/// The GitHub connections of an organization or of the signed-in person.
#[derive(Debug, Serialize, ToSchema)]
pub struct OwnerConnectionView {
    /// Where to install the app (with the owner as `state`); `None` while the platform has not
    /// created the app.
    pub install_url: Option<String>,
    pub slug: Option<String>,
    /// Whether the caller may connect and disconnect installations here.
    pub can_manage: bool,
    pub installations: Vec<InstallationView>,
}

/// Whose connection an installation usable in a tenant is.
#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum InstallationSource {
    /// The tenant's organization.
    Organization,
    /// The signed-in person's own account.
    Personal,
}

/// An installation usable in a tenant.
#[derive(Debug, Serialize, ToSchema)]
pub struct TenantInstallationView {
    pub installation_id: i64,
    pub account: String,
    pub source: InstallationSource,
    pub created_at: String,
}

/// GitHub in a tenant: whether the app exists, and the installations the caller can use here
/// (the organization's and their own).
#[derive(Debug, Serialize, ToSchema)]
pub struct ConnectionView {
    /// Whether the platform has created the GitHub App.
    pub configured: bool,
    pub slug: Option<String>,
    pub installations: Vec<TenantInstallationView>,
}

/// What GitHub's setup redirect brings back.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BindInput {
    pub installation_id: i64,
    /// OAuth code of the installing person (the app asks for it during installation).
    pub code: String,
}

/// Disconnecting an installation that sources still read through.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct UnbindQuery {
    /// Disconnect even though application sources read through the installation (they lose it
    /// and stop deploying on push).
    #[serde(default)]
    pub force: bool,
}

fn source_of(owner: InstallationOwner) -> InstallationSource {
    match owner {
        InstallationOwner::Organization(_) => InstallationSource::Organization,
        InstallationOwner::User(_) => InstallationSource::Personal,
    }
}

/// The installations of an owner with the number of sources reading through each.
async fn owner_view(
    state: &AppStateRef,
    owner: InstallationOwner,
    can_manage: bool,
) -> ApiResult<OwnerConnectionView> {
    let app = state.github.github_app().await?;
    let mut installations = Vec::new();
    for i in state.github.github_installations(owner).await? {
        installations.push(InstallationView {
            sources: state
                .github
                .github_installation_sources(i.installation_id)
                .await?,
            installation_id: i.installation_id,
            account: i.account,
            created_at: crate::clock::format(i.created_at),
        });
    }
    // The owner comes back as `state`, so the setup page knows where to connect.
    let target = match owner {
        InstallationOwner::Organization(org) => format!("organization:{org}"),
        InstallationOwner::User(_) => "user".to_owned(),
    };
    Ok(OwnerConnectionView {
        install_url: app
            .as_ref()
            .map(|a| format!("{}/installations/new?state={target}", a.html_url)),
        slug: app.map(|a| a.slug),
        can_manage,
        installations,
    })
}

/// The account of an installation, after GitHub confirms that the person who just installed it
/// can access it (an installation id alone could be guessed).
async fn confirmed_account(state: &AppStateRef, input: &BindInput) -> ApiResult<String> {
    let app = configured_app(state).await?;
    let secret = open(
        vault(state)?,
        "github-app:client-secret",
        &app.sealed_client_secret,
    )?;
    let github = client(state);
    let unreachable = |e: String| ApiError::new(StatusCode::BAD_GATEWAY, "github_unreachable", e);
    let user = github
        .user_token(&app.client_id, &secret, &input.code)
        .await
        .map_err(unreachable)?;
    github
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
        })
}

/// Connects a confirmed installation to its owner.
async fn bind(
    state: &AppStateRef,
    owner: InstallationOwner,
    input: &BindInput,
    entry: AuditEntry,
) -> ApiResult<InstallationView> {
    let account = confirmed_account(state, input).await?;
    let installation = GitHubInstallation {
        installation_id: input.installation_id,
        owner,
        account,
        created_at: crate::clock::now(),
    };
    let entry = entry.after(serde_json::json!({
        "installation_id": installation.installation_id,
        "account": installation.account,
        "scope": source_of(owner),
    }));
    match state
        .github
        .bind_github_installation(&installation, entry)
        .await
    {
        Err(StoreError::Conflict) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "installation_taken",
            "this installation is connected to another organization or person",
        )),
        other => other.map_err(ApiError::from),
    }?;
    Ok(InstallationView {
        sources: state
            .github
            .github_installation_sources(installation.installation_id)
            .await?,
        installation_id: installation.installation_id,
        account: installation.account,
        created_at: crate::clock::format(installation.created_at),
    })
}

/// Disconnects an installation of the owner; refuses while sources read through it unless
/// forced (they would stop building from it and stop deploying on push).
async fn unbind(
    state: &AppStateRef,
    owner: InstallationOwner,
    id: i64,
    force: bool,
    entry: AuditEntry,
) -> ApiResult<StatusCode> {
    let installation = state
        .github
        .github_installation(id)
        .await?
        .filter(|i| i.owner == owner)
        .ok_or_else(ApiError::not_found)?;
    let sources = state.github.github_installation_sources(id).await?;
    if sources > 0 && !force {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "installation_in_use",
            format!(
                "{sources} application source(s) read through this installation; connect them \
                 differently first, or disconnect with force=true (they lose the installation \
                 and stop deploying on push)"
            ),
        ));
    }
    let entry = entry.before(serde_json::json!({
        "installation_id": id,
        "account": installation.account,
        "scope": source_of(owner),
        "sources": sources,
    }));
    state
        .github
        .unbind_github_installation(id, Some(owner), entry)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The organization, if the caller sees it (404 otherwise), and whether they manage it.
async fn organization_scope(state: &AppStateRef, authed: &Authed, org: Uuid) -> ApiResult<bool> {
    if !authed.actor.can(Permission::OrgRead, Scope::Org(org)) {
        return Err(ApiError::not_found());
    }
    state
        .store
        .organization(org)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(authed.actor.can(Permission::OrgManage, Scope::Org(org)))
}

fn personal_only(authed: &Authed) -> ApiResult<()> {
    if authed.actor.grant.is_some() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "personal GitHub connections are made by the person, not with a management token",
        ));
    }
    Ok(())
}

/// GitHub in a tenant: whether the app exists and the installations the caller can use here.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/github", tag = "applications",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = ConnectionView)))]
pub async fn connection(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<ConnectionView>> {
    tenant_scope(&state, &authed, tenant).await?;
    let app = state.github.github_app().await?;
    let installations = state
        .github
        .tenant_github_installations(tenant, Some(authed.actor.user.id))
        .await?;
    Ok(Json(ConnectionView {
        configured: app.is_some(),
        slug: app.map(|a| a.slug),
        installations: installations
            .into_iter()
            .map(|i| TenantInstallationView {
                installation_id: i.installation_id,
                account: i.account,
                source: source_of(i.owner),
                created_at: crate::clock::format(i.created_at),
            })
            .collect(),
    }))
}

/// The organization's GitHub connections (members read them; owners and admins manage them).
#[utoipa::path(get, path = "/api/v1/organizations/{org}/github", tag = "organizations",
    params(("org" = Uuid, Path)), responses((status = 200, body = OwnerConnectionView)))]
pub async fn organization(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
) -> ApiResult<Json<OwnerConnectionView>> {
    let can_manage = organization_scope(&state, &authed, org).await?;
    Ok(Json(
        owner_view(&state, InstallationOwner::Organization(org), can_manage).await?,
    ))
}

/// Connects an installation to the organization: every tenant of it can use its repositories.
/// Owners and admins only.
#[utoipa::path(post, path = "/api/v1/organizations/{org}/github/installations",
    tag = "organizations", params(("org" = Uuid, Path)), request_body = BindInput,
    responses((status = 201, body = InstallationView)))]
pub async fn bind_organization(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
    Json(input): Json<BindInput>,
) -> ApiResult<(StatusCode, Json<InstallationView>)> {
    organization_scope(&state, &authed, org).await?;
    authed.require(Permission::OrgManage, Scope::Org(org))?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "github.installation.bind",
        "github",
    )
    .org(org);
    let view = bind(&state, InstallationOwner::Organization(org), &input, entry).await?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// Disconnects an installation from the organization (the app stays installed on GitHub).
/// Refused with 409 while application sources read through it, unless `force=true`.
#[utoipa::path(delete, path = "/api/v1/organizations/{org}/github/installations/{id}",
    tag = "organizations", params(("org" = Uuid, Path), ("id" = i64, Path), UnbindQuery),
    responses((status = 204), (status = 409, body = super::ErrorBody)))]
pub async fn unbind_organization(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((org, id)): Path<(Uuid, i64)>,
    Query(query): Query<UnbindQuery>,
) -> ApiResult<StatusCode> {
    organization_scope(&state, &authed, org).await?;
    authed.require(Permission::OrgManage, Scope::Org(org))?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "github.installation.unbind",
        "github",
    )
    .org(org);
    unbind(
        &state,
        InstallationOwner::Organization(org),
        id,
        query.force,
        entry,
    )
    .await
}

/// The signed-in person's own GitHub connections (usable in every tenant they work in).
#[utoipa::path(get, path = "/api/v1/me/github", tag = "account",
    responses((status = 200, body = OwnerConnectionView)))]
pub async fn personal(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<OwnerConnectionView>> {
    let owner = InstallationOwner::User(authed.actor.user.id);
    Ok(Json(
        owner_view(&state, owner, authed.actor.grant.is_none()).await?,
    ))
}

/// Connects an installation to the signed-in person.
#[utoipa::path(post, path = "/api/v1/me/github/installations", tag = "account",
    request_body = BindInput, responses((status = 201, body = InstallationView)))]
pub async fn bind_personal(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<BindInput>,
) -> ApiResult<(StatusCode, Json<InstallationView>)> {
    personal_only(&authed)?;
    let user = authed.actor.user.id;
    let entry = AuditEntry::new(Some(user), "github.installation.bind", "github");
    let view = bind(&state, InstallationOwner::User(user), &input, entry).await?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// Disconnects one of the person's installations (the app stays installed on GitHub). Refused
/// with 409 while application sources read through it, unless `force=true`.
#[utoipa::path(delete, path = "/api/v1/me/github/installations/{id}", tag = "account",
    params(("id" = i64, Path), UnbindQuery),
    responses((status = 204), (status = 409, body = super::ErrorBody)))]
pub async fn unbind_personal(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<i64>,
    Query(query): Query<UnbindQuery>,
) -> ApiResult<StatusCode> {
    personal_only(&authed)?;
    let user = authed.actor.user.id;
    let entry = AuditEntry::new(Some(user), "github.installation.unbind", "github");
    unbind(
        &state,
        InstallationOwner::User(user),
        id,
        query.force,
        entry,
    )
    .await
}

/// A repository with the installation that reads it and whose connection that is.
#[derive(Debug, Serialize, ToSchema)]
pub struct RepositoryView {
    pub installation_id: i64,
    /// The organization's connection or the caller's own.
    pub source: InstallationSource,
    /// GitHub account of the installation.
    pub account: String,
    #[serde(flatten)]
    pub repository: crate::github::InstalledRepository,
}

/// Repositories for the repository picker: those of the organization's installations and of the
/// caller's own, each tagged with its source.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/github/repositories", tag = "applications",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = [RepositoryView])))]
pub async fn repositories(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Vec<RepositoryView>>> {
    tenant_scope(&state, &authed, tenant).await?;
    let mut list = Vec::new();
    for installation in state
        .github
        .tenant_github_installations(tenant, Some(authed.actor.user.id))
        .await?
    {
        let id = installation.installation_id;
        let token = installation_token(&state, id)
            .await
            .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "github_unreachable", e))?;
        let repositories = client(&state)
            .installation_repositories(&token)
            .await
            .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "github_unreachable", e))?;
        let source = source_of(installation.owner);
        list.extend(repositories.into_iter().map(|repository| RepositoryView {
            installation_id: id,
            source,
            account: installation.account.clone(),
            repository,
        }));
    }
    // The organization's first, then the caller's own, each by name.
    let personal = |r: &RepositoryView| matches!(r.source, InstallationSource::Personal);
    list.sort_by(|a, b| {
        (personal(a), &a.repository.full_name).cmp(&(personal(b), &b.repository.full_name))
    });
    Ok(Json(list))
}

/// A push or installation event from GitHub. Pushes to the branch of a source with automatic
/// deployment start a deployment of the matching environment; a deleted installation is
/// disconnected from its organization or person. Answers 401 for a missing or wrong signature.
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
                // The pushed commit (never the zeros of a deleted branch).
                let after = event["after"]
                    .as_str()
                    .map(str::to_ascii_lowercase)
                    .filter(|sha| {
                        crate::git_refs::is_commit(sha) && sha.bytes().any(|b| b != b'0')
                    });
                super::hosting::deploy_push(
                    &state,
                    repository,
                    (branch, after.as_deref()),
                    &delivery,
                )
                .await?;
            }
        }
        "pull_request" => {
            if let Some(pr) = super::environments::PullRequest::from_event(&event) {
                let delivery = header("x-github-delivery")
                    .chars()
                    .take(64)
                    .collect::<String>();
                super::environments::pull_request(&state, &pr, &delivery).await?;
            }
        }
        "installation" if event["action"] == "deleted" => {
            if let Some(id) = event["installation"]["id"].as_i64() {
                let mut entry = AuditEntry::new(None, "github.installation.unbind", "github")
                    .after(serde_json::json!({ "installation_id": id, "by": "github" }));
                // The organization's log records it when its connection goes.
                if let Some(GitHubInstallation {
                    owner: InstallationOwner::Organization(org),
                    ..
                }) = state.github.github_installation(id).await?
                {
                    entry = entry.org(org);
                }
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
