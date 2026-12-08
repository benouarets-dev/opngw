//! Management API (REST/JSON, OpenAPI 3.1). The preferred endpoint form is `/api/…?api-version=1`;
//! `/api/v1/…` remains available for compatibility during the migration.

mod account;
mod acme;
mod app_apis;
pub(crate) mod app_dns;
mod app_requests;
mod applications;
mod apps;
mod container_registries;
pub use apps::live_activity_token_is_valid;
mod billing;
mod environments;
mod github;
mod github_oidc;
mod grants;
mod hosting;
mod mfa;
mod objects;
mod queues;
pub mod workflow_bindings;
mod workflows;
mod wrangler;
pub(crate) use config::republish;
pub(crate) use hosting::redeploy_environment;
pub(crate) use provisioning::new_provisioning_jobs;
mod advisors;
mod analytics_engine;
mod browser;
mod browser_live;
mod bucket_domains;
mod bucket_objects;
mod bucket_policy;
mod cache;
mod changes;
mod cli_login;
pub(crate) mod config;
mod database_branches;
mod databases;
mod declarative;
pub mod deletions;
mod dev_bindings;
mod discovery;
mod dispatch;
mod dns;
pub(crate) mod dns_records;
pub(crate) mod domain_trust;
mod domains;
pub(crate) mod editor;
pub(crate) mod email;
pub mod email_bindings;
mod email_delivery;
mod email_dns;
mod email_mta;
mod email_onboarding;
mod email_routing;
mod email_sending;
mod exports;
mod firewall;
mod iceberg;
pub mod image_bindings;
mod import;
mod infrastructure;
mod live;
pub mod login;
mod metering;
mod nodes;
mod org_delete;
mod organizations;
mod pipelines;
mod pki;
mod platform;
mod platform_login;
mod portal;
mod postgres;
mod postgres_upgrades;
mod privacy;
mod provisioning;
mod realm_attributes;
mod realm_federation;
mod realm_orgs;
mod realm_scim;
mod realm_sso;
pub(crate) mod realms;
pub(crate) mod realtime;
pub mod realtime_bindings;
mod realtime_kit;
mod realtime_sfu;
mod registry;
mod reserved;
mod retention;
mod schema;
mod scim;
mod scripts;
mod secrets;
mod simulate;
mod sso;
mod storage;
pub(crate) mod stream;
pub mod stream_bindings;
mod stream_jobs;
mod stream_play;
mod stream_upload;
pub(crate) mod tokens;
mod traffic;
mod transfer;
mod turnstile;
mod updates;
mod versions;

pub(crate) use pki::{
    ROOT_CA, TENANT_CA, authority, create_authorities, revocation, revocation_urls,
};

use std::sync::Arc;

use axum::Router;
use axum::extract::{DefaultBodyLimit, FromRequestParts, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header, request::Parts};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use serde::Serialize;
use time::Duration;
use utoipa::{OpenApi, ToSchema};
use webauthn_rs::Webauthn;

use crate::auth::{self, Ceremonies};
use crate::clock;
use crate::config::SessionConfig;
use crate::domain::{Actor, Permission, Scope, Surface};
use crate::store::{
    AcmeServerStore, AcmeStore, ConfigStore, InfrastructureStore, PkiStore, SecretStore, SsoStore,
    Store, StoreError,
};
use crate::sync::{Signer, SyncHub};
use opngw_pki::vault::Vault;

/// Shared state of all handlers.
#[derive(Debug)]
pub struct AppState {
    /// Realtime: TURN credentials (ADR-0154).
    pub realtime: Arc<crate::realtime::Realtime>,
    /// Analytics Engine settings (ADR-0140).
    pub analytics_engine: crate::analytics_engine::AnalyticsEngineConfig,
    /// Persistence of accounts, organizations and audit log.
    pub store: Arc<dyn Store>,
    /// Persistence of the gateway configuration.
    pub config: Arc<dyn ConfigStore>,
    /// Signs configuration snapshots.
    pub signer: Arc<Signer>,
    /// Distributes new snapshots to the sync API subscribers.
    pub hub: Arc<SyncHub>,
    /// Persistence of the PKI.
    pub pki: Arc<dyn PkiStore>,
    /// Persistence of the ACME client.
    pub acme: Arc<dyn AcmeStore>,
    /// Persistence of infrastructure providers and their sealed credentials.
    pub infrastructure: Arc<dyn InfrastructureStore>,
    /// Persistence of platform-wide encrypted secrets.
    pub secrets: Arc<dyn SecretStore>,
    /// Hosted applications (M18).
    pub applications: Arc<dyn crate::store::ApplicationStore>,
    /// Registries for builds of hosted applications; `None`: no builds (ADR-0058).
    pub hosting_config: Option<crate::config::HostingConfig>,
    /// GitHub App and its installations (ADR-0059).
    pub github: Arc<dyn crate::store::GitHubStore>,
    /// Application secrets and deployments (M18).
    pub hosting: Arc<dyn crate::store::HostingStore>,
    /// Desired and reported state of runner nodes (M18).
    pub runners: Arc<dyn crate::store::RunnerStore>,
    /// Wakes connected runners when their assignment changes.
    pub runner_hub: Arc<crate::runner::RunnerHub>,
    /// Buckets and access keys of the object storage (M19).
    pub storage: Arc<dyn crate::store::StorageStore>,
    /// Wakes connected storage nodes when buckets or keys change.
    pub storage_hub: Arc<crate::storage::StorageHub>,
    /// SQLite databases and their tokens (M19).
    pub databases: Arc<dyn crate::store::DatabaseStore>,
    /// Rows of tenants for export and import (ADR-0071).
    pub transfer: Arc<dyn crate::store::TransferStore>,
    /// Where exports and uploaded imports are written (next to the database).
    pub transfer_dir: std::path::PathBuf,
    /// Wakes connected database nodes when databases or tokens change.
    pub database_hub: Arc<crate::databases::DatabaseHub>,
    /// Wakes the ACME issuer after a new request.
    pub acme_wake: Arc<tokio::sync::Notify>,
    /// Whether an `[acme]` section is configured.
    pub acme_enabled: bool,
    /// URL prefixes allowed for webhook DNS providers (`[acme] dns_webhooks`, normalized).
    pub dns_webhooks: Vec<String>,
    /// URL prefixes allowed for Technitium DNS providers (`[dns.technitium] allowed_urls`,
    /// normalized).
    pub dns_technitium: Vec<String>,
    /// Domain suffixes verified by installation trust (`[domains] trusted_suffixes`, ADR-0115
    /// §5).
    pub trusted_domains: Vec<String>,
    /// Persistence of console SSO.
    pub sso: Arc<dyn SsoStore>,
    /// Persistence of user directories.
    pub realms: Arc<dyn crate::store::RealmStore>,
    /// Persistence of organizations and roles of user directories.
    pub realm_orgs: Arc<dyn crate::store::RealmOrgStore>,
    /// Directory profile schemas and values.
    pub realm_attributes: Arc<dyn crate::store::RealmAttributeStore>,
    /// External providers of user directories.
    pub realm_federation: Arc<dyn crate::store::RealmFederationStore>,
    /// Enterprise SSO of directory organizations (ADR-0109).
    pub realm_sso: Arc<dyn crate::store::RealmSsoStore>,
    /// Pending passkey ceremonies of user directories.
    pub realm_ceremonies: login::Ceremonies,
    /// Sign-in pages of user directories.
    pub login: login::LoginSettings,
    /// Sends mails to people of user directories; `None` without `[mail]`.
    pub mail: Option<crate::mail::Mailer>,
    /// Email sending for applications (ADR-0108); `None` without `[email]`.
    pub email: Option<Arc<crate::email::Email>>,
    /// Usage and billing (ADR-0110).
    pub billing: Arc<crate::billing::Billing>,
    /// Persistence of SCIM provisioning.
    pub scim: Arc<dyn crate::store::ScimStore>,
    /// HTTP client for identity providers.
    pub oidc: crate::sso::oidc::Client,
    /// TXT lookups for domain verification (ADR-0043).
    pub dns: Arc<dyn crate::domains::TxtLookup>,
    /// Persistence of the internal ACME server.
    pub acme_server: Arc<dyn AcmeServerStore>,
    /// Seals CA keys; `None` if the PKI is not configured.
    pub vault: Option<Arc<Vault>>,
    /// Base URL for CRL distribution points.
    pub pki_public_url: Option<String>,
    /// WebAuthn relying party.
    pub webauthn: Webauthn,
    /// Pending WebAuthn ceremonies.
    pub ceremonies: Ceremonies,
    /// Origin of the console this surface serves (CSRF check, SSO callback).
    pub origin: String,
    /// Origin of the tenant console (invitation links point there).
    pub tenant_origin: String,
    /// Which console this state serves (ADR-0017).
    pub surface: Surface,
    /// Session lifetimes.
    pub sessions: SessionConfig,
    /// Self-service organizations (ADR-0165).
    pub organizations: crate::config::OrganizationsConfig,
    /// The organizations' registry (ADR-0077); `None` without `[registry]`.
    pub registry: Option<Arc<crate::registry::Registry>>,
    /// Logins at the registry.
    pub registry_store: Arc<dyn crate::store::RegistryStore>,
    /// Sign-ins and push notifications of the mobile app (ADR-0078), shared by both surfaces.
    pub apps: Arc<crate::apps::Apps>,
    /// In-dashboard updates through the updater container (ADR-0079).
    pub updates: Arc<crate::updates::Updates>,
}

pub(crate) type AppStateRef = Arc<AppState>;

/// Issuer of GitHub Actions' OIDC ID tokens (ADR-0113).
pub const GITHUB_OIDC_ISSUER: &str = github_oidc::ISSUER;

/// Error response: `{"error": "<code>", "message": "<text>"}`.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
    /// Findings that come with the error (the Wrangler translation's, ADR-0122).
    diagnostics: Option<Box<serde_json::Value>>,
}

#[derive(Serialize, ToSchema)]
struct ErrorBody {
    /// Machine-readable code.
    error: &'static str,
    /// Human-readable message.
    message: String,
    /// Findings behind the error (`wrangler_unsupported`: the translation's diagnostics,
    /// ADR-0122 §2; `approval_required`: `approvals` with `grant`, `code`, `url` and `summary`
    /// of each management access request the deployment waits on, ADR-0138).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    diagnostics: Option<serde_json::Value>,
}

impl ApiError {
    /// The HTTP status.
    pub(crate) fn status(&self) -> StatusCode {
        self.status
    }

    /// The message for people.
    pub(crate) fn message(&self) -> &str {
        &self.message
    }

    pub(crate) fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            diagnostics: None,
        }
    }

    /// The error with findings in its body (`diagnostics`).
    pub(crate) fn with_diagnostics(mut self, diagnostics: serde_json::Value) -> Self {
        self.diagnostics = Some(Box::new(diagnostics));
        self
    }
    fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", message)
    }
    /// Prefixes the message with the place in a document it refers to, e.g. `routes[2]`.
    fn at(mut self, place: impl std::fmt::Display) -> Self {
        self.message = format!("{place}: {}", self.message);
        self
    }
    fn unauthorized() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", "sign-in required")
    }
    fn forbidden() -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", "missing permission")
    }
    pub(crate) fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", "not found")
    }
    fn sign_in_failed() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "sign_in_failed", "sign-in failed")
    }
    /// Logs an unexpected failure and answers 500 without details.
    fn internal(err: &dyn std::fmt::Display) -> Self {
        tracing::error!(error = %err, "internal failure");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "internal error",
        )
    }
    fn unavailable(message: impl Into<String>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable", message)
    }
}

impl From<StoreError> for ApiError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::Conflict => Self::new(StatusCode::CONFLICT, "conflict", "already exists"),
            StoreError::NotFound => Self::not_found(),
            StoreError::Rejected(message) => {
                Self::new(StatusCode::UNPROCESSABLE_ENTITY, "rejected", message)
            }
            StoreError::Invalid(message) => {
                Self::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid", message)
            }
            StoreError::Database(ref db) if busy(db) => {
                tracing::warn!(error = %err, "store busy");
                Self::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "busy",
                    "the control plane's database is busy; try again",
                )
            }
            StoreError::Database(_) | StoreError::Corrupt(_) => {
                tracing::error!(error = %err, "store failure");
                Self::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "internal error",
                )
            }
        }
    }
}

impl From<webauthn_rs::prelude::WebauthnError> for ApiError {
    fn from(err: webauthn_rs::prelude::WebauthnError) -> Self {
        tracing::info!(error = %err, "webauthn ceremony rejected");
        Self::new(
            StatusCode::BAD_REQUEST,
            "webauthn",
            "the passkey ceremony failed",
        )
    }
}

/// A locked or contended store (SQLite busy/locked, PostgreSQL serialization failure, deadlock or
/// lock timeout, an exhausted pool): the request may succeed when retried.
fn busy(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::PoolTimedOut => true,
        sqlx::Error::Database(db) => matches!(
            db.code().as_deref(),
            Some("5" | "6" | "261" | "262" | "517" | "40001" | "40P01" | "55P03")
        ),
        _ => false,
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let retry = self.status == StatusCode::SERVICE_UNAVAILABLE && self.code == "busy";
        let body = ErrorBody {
            error: self.code,
            message: self.message,
            diagnostics: self.diagnostics.map(|d| *d),
        };
        let mut response = (self.status, axum::Json(body)).into_response();
        if retry {
            response.headers_mut().insert(
                axum::http::header::RETRY_AFTER,
                axum::http::HeaderValue::from_static("2"),
            );
        }
        response
    }
}

/// Result type of handlers.
type ApiResult<T> = Result<T, ApiError>;

/// The signed-in user, resolved from the session cookie.
#[derive(Debug)]
pub struct Authed {
    /// User with memberships.
    pub actor: Actor,
    /// Hash of the session token.
    pub token_hash: Vec<u8>,
    /// The app session making the request (ADR-0078); `None` for browser sessions and tokens.
    pub app_login: Option<uuid::Uuid>,
    /// The kind of credential.
    pub via: Via,
}

/// The kind of credential of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    /// A browser session (cookie).
    Session,
    /// An app session (ADR-0078).
    App,
    /// An interactive login of the command line tool (ADR-0089).
    Cli,
    /// A management token, an access grant or a CI token.
    Token,
}

impl Authed {
    /// Fails with 403 unless the actor holds the permission.
    fn require(&self, permission: Permission, scope: Scope) -> ApiResult<()> {
        if self.actor.can(permission, scope) {
            Ok(())
        } else {
            Err(ApiError::forbidden())
        }
    }
}

impl FromRequestParts<AppStateRef> for Authed {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppStateRef) -> Result<Self, ApiError> {
        if let Some(bearer) = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
        {
            let bearer = bearer.trim();
            if bearer.starts_with(apps::PREFIX) {
                return apps::authenticate(state, &parts.method, parts.uri.path(), bearer).await;
            }
            if bearer.starts_with(crate::management_access::PREFIX) {
                let path = parts.uri.path();
                return grants::authenticate(state, &parts.method, path, bearer).await;
            }
            if bearer.starts_with(github_oidc::PREFIX) {
                let path = parts.uri.path();
                return github_oidc::authenticate(state, &parts.method, path, bearer).await;
            }
            if bearer.starts_with(crate::cli_login::PREFIX) {
                let path = parts.uri.path();
                return cli_login::authenticate(state, &parts.method, path, bearer).await;
            }
            if bearer.starts_with(crate::cli_login::PLATFORM_PREFIX) {
                let path = parts.uri.path();
                return platform_login::authenticate(state, &parts.method, path, bearer).await;
            }
            return tokens::authenticate(state, parts.uri.path(), bearer).await;
        }
        let secret = parts
            .headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(auth::session_from_cookie_header)
            .ok_or_else(ApiError::unauthorized)?;
        let token_hash = auth::hash_token(secret);
        let session = state
            .store
            .session(&token_hash)
            .await?
            .ok_or_else(ApiError::unauthorized)?;
        let now = clock::now();
        let (_, idle) = state.sessions.limits(session.persistent);
        // A session is only valid on the surface it was created on (ADR-0017).
        if session.surface != state.surface {
            return Err(ApiError::unauthorized());
        }
        if session.expires_at <= now || session.last_seen_at + idle <= now {
            state.store.delete_session(&token_hash).await?;
            return Err(ApiError::unauthorized());
        }
        if now - session.last_seen_at > Duration::minutes(1) {
            state.store.touch_session(&token_hash, now).await?;
        }
        // An incomplete sign-in reaches only its MFA endpoints (ADR-0163 §5).
        if let Some(mfa) = session.mfa
            && !mfa::pending_reachable(mfa, &parts.method, parts.uri.path())
        {
            return Err(mfa::mfa_required());
        }
        let (user, orgs, tenants) = state
            .store
            .user_with_memberships(session.user_id)
            .await?
            .ok_or_else(ApiError::unauthorized)?;
        Ok(Self {
            actor: Actor {
                platform: state.surface == Surface::Platform,
                user,
                orgs,
                tenants,
                grant: None,
            },
            token_hash,
            app_login: None,
            via: Via::Session,
        })
    }
}

/// Rejects state-changing requests and WebSocket upgrades (browsers send cookies with cross-site
/// upgrades) whose `Origin` is not the console (CSRF, in addition to `SameSite=Strict`), and marks
/// every response as not cacheable. Requests with a bearer token carry no ambient credential, so
/// they need no origin.
async fn guard(State(state): State<AppStateRef>, request: Request, next: Next) -> Response {
    let websocket = request
        .headers()
        .get(header::UPGRADE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
    // A signed Live View URL carries its credential in the path, never an ambient one.
    let signed_live =
        request.method() == Method::GET && request.uri().path().contains("/browser/live/");
    let safe = signed_live
        || (matches!(
            *request.method(),
            Method::GET | Method::HEAD | Method::OPTIONS
        ) && !websocket)
        || request
            .headers()
            .get(header::AUTHORIZATION)
            .is_some_and(|v| v.as_bytes().starts_with(b"Bearer "));
    let origin_ok = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|o| o == state.origin);
    let mut response = if safe || origin_ok {
        next.run(request).await
    } else {
        ApiError::new(
            StatusCode::FORBIDDEN,
            "csrf",
            "cross-origin request rejected",
        )
        .into_response()
    };
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// Requires an explicit management API version on the versionless `/api` surface.
async fn require_api_version(request: Request, next: Next) -> Response {
    let versions = request
        .uri()
        .query()
        .into_iter()
        .flat_map(|query| url::form_urlencoded::parse(query.as_bytes()))
        .filter(|(key, _)| key == "api-version")
        .map(|(_, value)| value.into_owned())
        .collect::<Vec<_>>();
    if versions.as_slice() != ["1"] {
        return ApiError::bad_request(
            "provide exactly one supported api-version query parameter (1)",
        )
        .into_response();
    }
    next.run(request).await
}

/// OpenAPI document of the management API.
#[derive(Debug, OpenApi)]
#[openapi(
    info(title = "opngw management API", version = "1", license(name = "AGPL-3.0-only")),
    paths(
        account::setup_status, account::setup_start, account::setup_finish,
        account::login_start, account::login_finish, account::logout, account::logout_everywhere,
        account::sessions, account::revoke_session,
        account::me, account::passkeys, account::passkey_start, account::passkey_finish,
        account::passkey_delete, account::generate_recovery_codes, account::recovery_status,
        account::recovery_login, tokens::list, tokens::create, tokens::revoke, tokens::current,
        organizations::list, organizations::create, organizations::get, organizations::rename,
        org_delete::deletion, org_delete::delete,
        deletions::list, deletions::preview, deletions::create, deletions::cancel,
        deletions::tenant_deletion, deletions::organization_deletion,
        organizations::tenants, organizations::create_tenant, organizations::regions,
        domains::list, domains::add, domains::verify, domains::set_home, domains::remove,
        organizations::set_region,
        organizations::members, organizations::set_member, organizations::remove_member,
        organizations::tenant_members, organizations::set_tenant_member,
        organizations::remove_tenant_member,
        organizations::invite, organizations::invitations,
        organizations::invitation_preview, organizations::invitation_start,
        organizations::invitation_finish, organizations::invitation_accept,
        organizations::org_audit, organizations::tenant_audit, organizations::verify_audit,
        organizations::export_audit, organizations::export_tenant_audit,
        config::pools, config::create_pool, config::update_pool, config::delete_pool,
        config::apis, config::create_api, config::delete_api, config::set_api_schema,
        versions::create_version, versions::update_version, versions::delete_version,
        versions::set_version_schema, versions::delete_version_schema, versions::usage,
        import::import,
        config::delete_api_schema,
        config::routes, config::create_route, config::update_route, config::set_route_crs, config::delete_route,
        cache::purge,
        metering::summary, metering::export,
        portal::get_settings, portal::update_settings, portal::catalog, portal::openapi_spec,
        portal::list_keys, portal::create_key, portal::delete_key,
        dns::list_zones, dns::get_zone, dns::create_zone, dns::delete_zone,
        dns::create_record, dns::update_record, dns::delete_record,
        config::deployments, config::deploy, config::rollback, config::rollout,
        config::changes, config::discard, declarative::export, declarative::apply,
        config::nodes, config::create_node, config::delete_node, config::sync_info,
        config::rollout_status, config::promote_rollout,
        nodes::setup_keys, nodes::create_setup_key, nodes::revoke_setup_key, nodes::approve_node,
        nodes::rotate_node,
        config::api_keys, config::create_api_key, config::rotate_api_key, config::delete_api_key,
        config::directories, config::create_directory, config::update_directory, config::delete_directory,
        platform::admins, platform::grant, platform::revoke, platform::transfer,
        platform::control_instances,
        reserved::get, reserved::set, reserved::set_platform,
        github_oidc::trusts, github_oidc::add_trust, github_oidc::delete_trust,
        github_oidc::exchange,
        grants::list, grants::read, grants::by_code, grants::approve, grants::deny,
        grants::rotate, grants::revoke,
        privacy::export_me, privacy::erase_me, privacy::export_user, privacy::erase_user,
        privacy::erase_credential,
        sso::platform_idp, sso::save_platform_idp, sso::delete_platform_idp, sso::bind_platform,
        sso::unbind_platform, sso::tenant_idp, sso::group_roles, sso::set_group_roles,
        scim::view, scim::create_token, scim::delete_token,
        realms::list, realms::create, realms::read, realms::update, realms::remove,
        realms::verify_domain, realms::rotate_key, realms::branding, realms::set_asset,
        realms::delete_asset, realms::clients, realms::client, realms::create_client,
        realms::update_client, realms::delete_client, realms::new_secret, realms::client_branding,
        realms::users, realms::user, realms::update_user, realm_orgs::roles, realm_orgs::create_role, realm_orgs::update_role, realm_orgs::delete_role,
        realm_attributes::list, realm_attributes::save, realm_attributes::remove,
        realm_attributes::values, realm_attributes::set_values,
        realm_federation::list, realm_federation::create, realm_federation::remove,
        realm_federation::links, realm_federation::link, realm_federation::unlink,
        realm_orgs::user_roles, realm_orgs::set_user_roles, realm_orgs::groups,
        realm_orgs::create_group, realm_orgs::delete_group, realm_orgs::user_groups,
        realm_orgs::set_user_groups, realm_orgs::organizations,
        realm_orgs::create_organization, realm_orgs::organization, realm_orgs::update_organization,
        realm_orgs::delete_organization, realm_orgs::members, realm_orgs::set_member,
        realm_orgs::remove_member, realms::sign_out_user, realms::export_user, realms::recover_user, realms::remove_totp,
        realms::delete_user, realms::invitations, realms::invite, realms::withdraw, sso::save_tenant_idp, sso::delete_tenant_idp,
        sso::bind_tenant, sso::unbind_tenant, sso::finish, sso::finish_saml,
        realm_sso::connections, realm_sso::view, realm_sso::save, realm_sso::remove,
        realm_sso::add_domain, realm_sso::verify_domain, realm_sso::remove_domain, realm_sso::test,
        realm_sso::create_setup_link, realm_sso::delete_setup_link, realm_sso::create_scim_token,
        realm_sso::delete_scim_token, realm_sso::audit,
        pki::status, pki::setup, pki::root_offline, pki::root_online, pki::ca_pem, pki::crl, pki::ocsp_post, pki::ocsp_get, pki::certificates, pki::issue, pki::revoke,
        infrastructure::list, infrastructure::create, infrastructure::update, infrastructure::delete, infrastructure::catalog,
        provisioning::create, provisioning::list, provisioning::read, provisioning::delete,
        provisioning::pools, provisioning::create_pool, provisioning::update_pool, provisioning::delete_pool,
        secrets::list, secrets::create, secrets::replace, secrets::delete,
        applications::list, applications::create, applications::validate, applications::read,
        applications::update, applications::remove,
        hosting::secrets, hosting::set_secret, hosting::delete_secret,
        container_registries::list, container_registries::create, container_registries::update,
        container_registries::delete, hosting::deployments,
        hosting::deploy, hosting::deployment, hosting::redeploy, hosting::restore_postgres,
        hosting::inputs,
        hosting::set_variable, hosting::delete_variable,
        hosting::source, hosting::set_source, hosting::delete_source, hosting::import,
        environments::replicas, environments::set_replicas, environments::openapi,
        app_dns::update_environment, app_dns::dns_sync,
        app_apis::apis, app_apis::versions,
        environments::environments, environments::open_preview, environments::delete_preview, environments::detect, wrangler::translate,
        environments::logs_stream, environments::deployment_events, environments::metrics,
        workflows::create, workflows::instances, workflows::instance, workflows::event,
        workflows::terminate, workflows::pause, workflows::resume, workflows::restart,
        workflows::retry, workflows::history, workflows::cron_triggers, workflows::triggers,
        queues::namespaces, queues::keys, queues::value, queues::put_value, queues::delete_value,
        queues::queues, queues::queue, queues::deliveries, queues::messages, queues::send,
        queues::purge, queues::redrive,
        dispatch::namespaces, dispatch::scripts, dispatch::script, dispatch::upload, dispatch::remove,
        changes::streams, changes::events, changes::deliveries, changes::retry, changes::apply_realtime,
        changes::realtime_settings, changes::rotate_key, changes::issue_token,
        changes::revoke_tokens, changes::connections, changes::kick,
        objects::storage, objects::hosts, objects::backups, objects::request_backup, hosting::restore_objects,
        email::domains, email::add_domain, email::domain, email::verify_domain,
        email::remove_domain, email::update_domain, email::keys, email::create_key,
        email::delete_key, email::send, email::messages, email::message, email_sending::send,
        email_sending::send_raw, email_sending::suppressions, email_sending::suppression,
        email_sending::create_suppression, email_sending::update_suppression,
        email_sending::delete_suppression, email_sending::import_suppressions,
        email_delivery::suppressions, email_delivery::add_suppression,
        email_delivery::remove_suppression, email_delivery::events,
        email_delivery::message_events, email_delivery::metrics, email_delivery::webhooks,
        email_delivery::create_webhook, email_delivery::delete_webhook,
        email_delivery::test_webhook, email_delivery::unsubscribe_state,
        email_delivery::unsubscribe, email_dns::preview, email_dns::apply, email_dns::rollback,
        email_onboarding::onboard, email_onboarding::onboarding, email_onboarding::verify,
        email_mta::delivery,
        billing::settings, billing::set_settings, billing::set_provider, billing::remove_provider,
        billing::plans, billing::create_plan, billing::update_plan, billing::delete_plan,
        billing::accounts, billing::set_account, billing::account_invoices, billing::set_invoice,
        billing::tenant_billing, billing::tenant_usage, billing::invoices, billing::checkout,
        billing::portal, billing::webhook,
        email_routing::domains, email_routing::domain, email_routing::put_domain,
        email_routing::verify_domain, email_routing::rules, email_routing::rule,
        email_routing::create_rule, email_routing::update_rule, email_routing::delete_rule,
        email_routing::destinations, email_routing::create_destination,
        email_routing::resend_destination, email_routing::delete_destination,
        email_routing::confirmation, email_routing::confirm, email_routing::activity,
        email_routing::metrics,
        hosting::logs, hosting::scale, hosting::managed_routes, hosting::set_sign_in, github::app, github::manifest, github::conversion, github::delete_app,
        github::connection, github::repositories, github::organization,
        github::bind_organization, github::unbind_organization, github::personal,
        github::bind_personal, github::unbind_personal,
        storage::buckets, storage::create_bucket, storage::delete_bucket, storage::keys,
        storage::create_key, storage::delete_key, storage::bucket_replication,
        storage::replication,
        bucket_objects::list_objects, bucket_objects::usage, bucket_objects::object,
        bucket_objects::download, bucket_objects::link, bucket_objects::put_object,
        bucket_objects::delete_object, bucket_objects::create_upload, bucket_objects::upload_part,
        bucket_objects::complete_upload, bucket_objects::abort_upload,
        bucket_objects::versioning, bucket_objects::set_versioning, bucket_objects::lifecycle,
        bucket_objects::set_lifecycle,
        bucket_domains::managed, bucket_domains::set_managed, bucket_domains::custom_domains,
        bucket_domains::add_custom_domain, bucket_domains::verify_custom_domain,
        bucket_domains::update_custom_domain, bucket_domains::remove_custom_domain,
        bucket_policy::policy, bucket_policy::set_policy, bucket_policy::sign,
        bucket_policy::revoke,
        advisors::sqlite_advisors, advisors::postgres_advisors, advisors::query_stats,
        advisors::query_logs,
        postgres_upgrades::upgrades, postgres_upgrades::schedule, postgres_upgrades::cancel,
        databases::databases, databases::database, databases::create_database,
        databases::update_database,
        databases::delete_database, databases::tokens, databases::create_token,
        databases::delete_token, databases::restore, databases::replicas, databases::regions, transfer::export, transfer::import,
        editor::sqlite_schemas, editor::sqlite_tables, editor::sqlite_table, editor::sqlite_rows,
        editor::sqlite_query, editor::pg_schemas, editor::pg_tables, editor::pg_table,
        editor::pg_rows, editor::pg_query,
        schema::sqlite_schema, schema::sqlite_create_index, schema::sqlite_drop_index,
        schema::pg_schema, schema::pg_create_index, schema::pg_rename_index, schema::pg_drop_index,
        schema::pg_add_foreign_key, schema::pg_alter_foreign_key, schema::pg_drop_foreign_key,
        schema::pg_row_security, schema::pg_create_policy, schema::pg_alter_policy,
        schema::pg_drop_policy,
        database_branches::sqlite_list, database_branches::sqlite_create,
        database_branches::sqlite_delete, database_branches::postgres_list,
        database_branches::postgres_create, database_branches::postgres_delete,
        postgres::list, postgres::read, postgres::jobs, postgres::job, postgres::export,
        postgres::download, postgres::import, postgres::create,
        postgres::remove, postgres::connection, postgres::restore,
        pki::certificate_pem, acme::list, acme::create, acme::delete,
        acme::server_info, acme::create_eab_key, acme::delete_eab_key,
        acme::environment_key, acme::rotate_environment_key, acme::revoke_environment_key,
        acme::list_dns_providers, acme::create_dns_provider, acme::delete_dns_provider, acme::preview_dns_record,
        acme::managed_dns_records, acme::managed_dns_drift, acme::reconcile_managed_dns,
        acme::create_managed_dns_record,
        acme::update_managed_dns_record, acme::delete_managed_dns_record,
        acme::preview_deployment_dns, acme::preview_saved_deployment_dns,
        acme::apply_saved_deployment_dns,
        acme::dns_declarations, acme::save_dns_declarations, acme::deployment_dns_declarations,
        firewall::rules, firewall::create_rule, firewall::update_rule, firewall::delete_rule,
        firewall::lists, firewall::create_list, firewall::update_list, firewall::delete_list,
        firewall::waf, firewall::set_waf, firewall::security_events, simulate::simulate,
        discovery::list, discovery::schema, scripts::inventory, traffic::traffic,
        retention::retention, retention::set_retention, browser::limits, browser::set_limits, realtime::keys, realtime::create_key,
        realtime::key, realtime::update_key, realtime::delete_key, realtime::usage,
        realtime::generate_ice_servers, realtime::generate, realtime::revoke,
        realtime_sfu::apps, realtime_sfu::create_app, realtime_sfu::update_app,
        realtime_sfu::delete_app, realtime_sfu::sessions, realtime_kit::meetings,
        realtime_kit::create_meeting, realtime_kit::meeting, realtime_kit::update_meeting,
        realtime_kit::presets, realtime_kit::put_preset, realtime_kit::delete_preset,
        realtime_kit::add_participant, realtime_kit::participants, realtime_kit::refresh_token,
        realtime_kit::delete_participant,
        stream::list, stream::create, stream::copy, stream::direct_upload, stream::clip,
        stream::video, stream::update_video, stream::delete_video, stream::create_token,
        stream::keys, stream::create_key, stream::delete_key, stream::webhook,
        stream::set_webhook, stream::delete_webhook, browser::egress, browser::set_egress, browser_live::sessions, browser_live::close, browser_live::live, browser_live::live_signed, browser_live::live_url,
        dev_bindings::relay,
        analytics_engine::query, analytics_engine::datasets,
        pipelines::list_streams, pipelines::create_stream, pipelines::get_stream,
        pipelines::update_stream, pipelines::delete_stream, pipelines::list_sinks,
        pipelines::create_sink, pipelines::get_sink, pipelines::delete_sink,
        pipelines::list_pipelines, pipelines::create_pipeline, pipelines::get_pipeline,
        pipelines::delete_pipeline, pipelines::validate_sql, pipelines::ingest,
        turnstile::list, turnstile::create, turnstile::show, turnstile::update,
        turnstile::delete, turnstile::rotate,
        iceberg::config, iceberg::list_namespaces, iceberg::create_namespace,
        iceberg::load_namespace, iceberg::namespace_exists, iceberg::drop_namespace,
        iceberg::namespace_properties, iceberg::list_tables, iceberg::create_table,
        iceberg::register_table, iceberg::load_table, iceberg::table_exists,
        iceberg::commit_table, iceberg::drop_table, iceberg::metrics, iceberg::rename_table,
        iceberg::list_catalogs, iceberg::get_catalog, iceberg::enable, iceberg::disable,
        iceberg::sql_query,
        exports::list, exports::create,
        exports::update, exports::delete, live::live, live::live_ws,
        registry::info, registry::repositories, registry::tags, registry::delete_manifest,
        registry::device, registry::approve, registry::deny, registry::logins,
        registry::revoke_login,
        cli_login::start, cli_login::token, cli_login::revoke, cli_login::install,
        cli_login::device, cli_login::approve, cli_login::deny,
        platform_login::approve, platform_login::deny, platform_login::list,
        platform_login::remove,
        apps::authorize, apps::token, apps::list, apps::revoke, apps::sign_out, apps::set_push,
        apps::clear_push, apps::create_pairing, apps::connect, apps::discovery, apps::push_config, apps::notifications,
        apps::ack_notifications, apps::pairing_status, apps::pairing_state,
        apps::confirm_pairing, apps::cancel_pairing, apps::devices, apps::remove_device, apps::user_devices, apps::remove_user_device,
        mfa::state_of, mfa::challenge_again, mfa::list, mfa::show,
        mfa::approve, mfa::handoff, mfa::deny, mfa::activity, updates::status, updates::set_channel, updates::request,
        updates::check, updates::set_auto,
    ),
    components(schemas(ErrorBody)),
    tags((name = "account", description = "Setup, sign-in and own account"),
         (name = "organizations", description = "Organizations, tenants, members, audit"),
         (name = "configuration", description = "Gateway configuration, deployments, nodes"),
         (name = "pki", description = "Certificate authority and certificates"),
         (name = "firewall", description = "Custom firewall rules and named lists (draft)"),
         (name = "applications", description = "Hosted applications and their manifests"),
         (name = "storage", description = "Object storage buckets and access keys"),
         (name = "databases", description = "SQLite databases and their tokens, managed PostgreSQL instances"),
         (name = "registry", description = "Image registries of the organizations"),
         (name = "email", description = "Email sending: domains, sending keys, messages"),
         (name = "billing", description = "Usage and billing: plans, invoices, payment provider"),
         (name = "email-routing", description = "Email routing: routing domains, rules, destination addresses, activity"),
         (name = "logs", description = "Traffic log, retention periods and log export"),
         (name = "browser", description = "Browser Run: limits of a tenant's browser sessions"),
         (name = "stream", description = "Stream: videos, uploads, signing keys and the webhook (Cloudflare's paths and envelope)"),
         (name = "pipelines", description = "Pipelines: streams, sinks, pipelines and the ingest endpoint (Cloudflare's paths and envelope)"),
         (name = "iceberg", description = "Iceberg REST catalogs of buckets (R2 Data Catalog): enabling, namespaces, tables, commits"),
         (name = "realtime", description = "Realtime: TURN keys and credentials, SFU apps and sessions, usage"),
         (name = "analytics_engine", description = "Analytics Engine: datasets and the SQL API (ADR-0140)"),
         (name = "turnstile", description = "Turnstile widgets: site keys and secrets (Cloudflare's paths and envelope, ADR-0160)"))
)]
pub struct ApiDoc;

/// Largest request with the metadata of an identity provider.
const METADATA_LIMIT: usize = 512 * 1024;
/// Largest request with a SAML response.
const SAML_LIMIT: usize = 256 * 1024;

/// Routes of the platform surface only (ADR-0017): installation setup, platform admins and IdP,
/// nodes, CA lifecycle, organizations, audit verification.
fn platform_routes() -> Router<AppStateRef> {
    Router::new()
        .route("/setup", get(account::setup_status))
        .route("/setup/start", post(account::setup_start))
        .route("/setup/finish", post(account::setup_finish))
        .route(
            "/platform/admins",
            get(platform::admins).post(platform::grant),
        )
        .route("/platform/admins/{user}", delete(platform::revoke))
        .route("/platform/super-admin", post(platform::transfer))
        .route(
            "/platform/control-instances",
            get(platform::control_instances),
        )
        .route(
            "/platform/reserved-domains",
            get(reserved::get).put(reserved::set),
        )
        .route(
            "/platform/organizations/{org}/platform",
            put(reserved::set_platform),
        )
        .route(
            "/platform/updates",
            get(updates::status).post(updates::request),
        )
        .route("/platform/updates/channel", put(updates::set_channel))
        .route("/platform/updates/auto", put(updates::set_auto))
        .route("/platform/updates/check", post(updates::check))
        .route(
            "/platform/infrastructure/providers",
            get(infrastructure::list).post(infrastructure::create),
        )
        .route(
            "/platform/infrastructure/providers/catalog",
            post(infrastructure::catalog),
        )
        .route(
            "/platform/infrastructure/providers/{id}",
            put(infrastructure::update).delete(infrastructure::delete),
        )
        .route(
            "/platform/infrastructure/provisioning-jobs",
            get(provisioning::list).post(provisioning::create),
        )
        .route(
            "/platform/infrastructure/provisioning-jobs/{id}",
            get(provisioning::read).delete(provisioning::delete),
        )
        .route(
            "/platform/infrastructure/node-pools",
            get(provisioning::pools).post(provisioning::create_pool),
        )
        .route(
            "/platform/infrastructure/node-pools/{id}",
            put(provisioning::update_pool).delete(provisioning::delete_pool),
        )
        .route(
            "/platform/secrets",
            get(secrets::list).post(secrets::create),
        )
        .route(
            "/platform/secrets/{id}",
            put(secrets::replace).delete(secrets::delete),
        )
        .route("/platform/users/export", get(privacy::export_user))
        .route("/platform/users/erase", post(privacy::erase_user))
        .route(
            "/platform/idp",
            get(sso::platform_idp)
                .put(sso::save_platform_idp)
                .delete(sso::delete_platform_idp)
                .layer(DefaultBodyLimit::max(METADATA_LIMIT)),
        )
        .route("/platform/idp/bind", post(sso::bind_platform))
        .route(
            "/platform/idp/bindings/{user}",
            delete(sso::unbind_platform),
        )
        .route("/nodes", get(config::nodes).post(config::create_node))
        .route("/nodes/{id}", delete(config::delete_node))
        .route("/nodes/{id}/approve", post(nodes::approve_node))
        .route("/nodes/{id}/rotate", post(nodes::rotate_node))
        .route(
            "/setup-keys",
            get(nodes::setup_keys).post(nodes::create_setup_key),
        )
        .route("/setup-keys/{id}", delete(nodes::revoke_setup_key))
        .route("/sync", get(config::sync_info))
        .route("/rollout", get(config::rollout_status))
        .route("/rollout/promote", post(config::promote_rollout))
        .route("/pki/setup", post(pki::setup))
        .route("/pki/ca/root/offline", post(pki::root_offline))
        .route("/pki/ca/root/online", post(pki::root_online))
        .route(
            "/organizations",
            get(organizations::list).post(organizations::create),
        )
        .route("/audit/verify", get(organizations::verify_audit))
        .route("/audit/export", get(organizations::export_audit))
}

fn account_routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/idp",
            get(sso::tenant_idp)
                .put(sso::save_tenant_idp)
                .delete(sso::delete_tenant_idp)
                .layer(DefaultBodyLimit::max(METADATA_LIMIT)),
        )
        .route(
            "/tenants/{tenant}/idp/groups",
            get(sso::group_roles).put(sso::set_group_roles),
        )
        .route("/tenants/{tenant}/idp/scim", get(scim::view))
        .route(
            "/tenants/{tenant}/idp/scim/tokens",
            post(scim::create_token),
        )
        .route(
            "/tenants/{tenant}/idp/scim/tokens/{id}",
            delete(scim::delete_token),
        )
        .route("/tenants/{tenant}/idp/bind", post(sso::bind_tenant))
        .route(
            "/tenants/{tenant}/idp/bindings/{user}",
            delete(sso::unbind_tenant),
        )
        .route("/auth/sso/finish", post(sso::finish))
        .route(
            "/auth/saml/finish",
            post(sso::finish_saml).layer(DefaultBodyLimit::max(SAML_LIMIT)),
        )
        .route("/auth/login/start", post(account::login_start))
        .route("/auth/login/finish", post(account::login_finish))
        .route("/auth/logout", post(account::logout))
        .route("/auth/recovery", post(account::recovery_login))
        .route(
            "/me/recovery-codes",
            get(account::recovery_status).post(account::generate_recovery_codes),
        )
        .route("/auth/logout-everywhere", post(account::logout_everywhere))
        .route("/account/sessions", get(account::sessions))
        .route("/account/sessions/{id}", delete(account::revoke_session))
        .route("/me", get(account::me).delete(privacy::erase_me))
        .route("/me/export", get(privacy::export_me))
        .route("/me/passkeys", get(account::passkeys))
        .route("/me/passkeys/start", post(account::passkey_start))
        .route("/me/passkeys/finish", post(account::passkey_finish))
        .route("/me/passkeys/{id}", delete(account::passkey_delete))
        .route("/me/tokens", get(tokens::list).post(tokens::create))
        .route("/me/tokens/{id}", delete(tokens::revoke))
        .route("/token", get(tokens::current))
}

fn organization_routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/organizations/{org}",
            get(organizations::get)
                .patch(organizations::rename)
                .delete(org_delete::delete),
        )
        .route("/organizations/{org}/deletion", get(org_delete::deletion))
        .route(
            "/organizations/{org}/tenants",
            get(organizations::tenants).post(organizations::create_tenant),
        )
        .route(
            "/organizations/{org}/tenants/{tenant}/region",
            put(organizations::set_region),
        )
        .route("/regions", get(organizations::regions))
        .route(
            "/organizations/{org}/domains",
            get(domains::list).post(domains::add),
        )
        .route(
            "/organizations/{org}/domains/{domain}",
            delete(domains::remove),
        )
        .route(
            "/organizations/{org}/domains/{domain}/verify",
            post(domains::verify),
        )
        .route(
            "/organizations/{org}/domains/{domain}/home",
            put(domains::set_home),
        )
        .route("/organizations/{org}/members", get(organizations::members))
        .route(
            "/organizations/{org}/members/{user}",
            put(organizations::set_member).delete(organizations::remove_member),
        )
        .route(
            "/organizations/{org}/invitations",
            get(organizations::invitations).post(organizations::invite),
        )
        .route("/organizations/{org}/audit", get(organizations::org_audit))
        .route(
            "/tenants/{tenant}/members",
            get(organizations::tenant_members),
        )
        .route(
            "/tenants/{tenant}/members/{user}",
            put(organizations::set_tenant_member).delete(organizations::remove_tenant_member),
        )
        .route("/tenants/{tenant}/audit", get(organizations::tenant_audit))
        .route(
            "/tenants/{tenant}/audit/export",
            get(organizations::export_tenant_audit),
        )
        .route(
            "/invitations/{token}",
            get(organizations::invitation_preview),
        )
        .route(
            "/invitations/{token}/start",
            post(organizations::invitation_start),
        )
        .route(
            "/invitations/{token}/finish",
            post(organizations::invitation_finish),
        )
        .route(
            "/invitations/{token}/accept",
            post(organizations::invitation_accept),
        )
}

/// API documents, versions (ADR-0028), the OpenAPI import (ADR-0032) and the declarative
/// configuration (ADR-0033).
fn version_routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/apis/{id}/schema",
            put(config::set_api_schema)
                .delete(config::delete_api_schema)
                .layer(document_limit()),
        )
        .route(
            "/tenants/{tenant}/apis/{id}/versions",
            post(versions::create_version),
        )
        .route("/tenants/{tenant}/apis/{id}/usage", get(versions::usage))
        .route(
            "/tenants/{tenant}/apis/{id}/versions/{name}",
            put(versions::update_version).delete(versions::delete_version),
        )
        .route(
            "/tenants/{tenant}/apis/{id}/versions/{name}/schema",
            put(versions::set_version_schema)
                .delete(versions::delete_version_schema)
                .layer(document_limit()),
        )
        .route(
            "/tenants/{tenant}/apis/import",
            post(import::import).layer(document_limit()),
        )
        .route(
            "/tenants/{tenant}/config",
            get(declarative::export)
                .put(declarative::apply)
                .layer(DefaultBodyLimit::max(CONFIG_LIMIT)),
        )
}

/// Body limit of a declarative configuration (ADR-0033); it carries the OpenAPI documents of all
/// APIs of a tenant.
const CONFIG_LIMIT: usize = 16 * 1024 * 1024;

/// Body limit of endpoints that take an OpenAPI document (2 MiB plus the request around it).
fn document_limit() -> DefaultBodyLimit {
    DefaultBodyLimit::max(opngw_waf::openapi::MAX_DOCUMENT_BYTES + 64 * 1024)
}

#[allow(clippy::too_many_lines)]
fn config_routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/public-certificates",
            get(acme::list).post(acme::create),
        )
        .route(
            "/tenants/{tenant}/public-certificates/{id}",
            axum::routing::delete(acme::delete),
        )
        .route("/tenants/{tenant}/acme-server", get(acme::server_info))
        .route(
            "/tenants/{tenant}/dns-providers",
            get(acme::list_dns_providers).post(acme::create_dns_provider),
        )
        .route(
            "/tenants/{tenant}/dns-providers/{id}",
            axum::routing::delete(acme::delete_dns_provider),
        )
        .route(
            "/tenants/{tenant}/dns-providers/{id}/records/preview",
            post(acme::preview_dns_record),
        )
        .route(
            "/tenants/{tenant}/dns-providers/{id}/records",
            post(acme::create_managed_dns_record),
        )
        .route(
            "/tenants/{tenant}/managed-dns-records",
            get(acme::managed_dns_records),
        )
        .route(
            "/tenants/{tenant}/managed-dns-records/drift",
            get(acme::managed_dns_drift),
        )
        .route(
            "/tenants/{tenant}/managed-dns-records/reconcile",
            post(acme::reconcile_managed_dns),
        )
        .route(
            "/tenants/{tenant}/managed-dns-records/{id}",
            put(acme::update_managed_dns_record).delete(acme::delete_managed_dns_record),
        )
        .route(
            "/tenants/{tenant}/deployments/{revision}/dns/preview",
            get(acme::preview_saved_deployment_dns).post(acme::preview_deployment_dns),
        )
        .route(
            "/tenants/{tenant}/deployments/{revision}/dns/apply",
            post(acme::apply_saved_deployment_dns),
        )
        .route(
            "/tenants/{tenant}/dns-declarations",
            get(acme::dns_declarations).put(acme::save_dns_declarations),
        )
        .route(
            "/tenants/{tenant}/deployments/{revision}/dns-declarations",
            get(acme::deployment_dns_declarations),
        )
        .route(
            "/tenants/{tenant}/acme-server/eab-keys",
            post(acme::create_eab_key),
        )
        .route(
            "/tenants/{tenant}/acme-server/eab-keys/{id}",
            axum::routing::delete(acme::delete_eab_key),
        )
        .route(
            "/tenants/{tenant}/applications/{id}/environments/{environment}/acme-key",
            get(acme::environment_key).delete(acme::revoke_environment_key),
        )
        .route(
            "/tenants/{tenant}/applications/{id}/environments/{environment}/acme-key/rotate",
            post(acme::rotate_environment_key),
        )
        .route("/pki", get(pki::status))
        .route(
            "/tenants/{tenant}/certificates",
            get(pki::certificates).post(pki::issue),
        )
        .route(
            "/tenants/{tenant}/certificates/{serial}/revoke",
            post(pki::revoke),
        )
        .route(
            "/tenants/{tenant}/certificates/{serial}/pem",
            get(pki::certificate_pem),
        )
        .route(
            "/tenants/{tenant}/api-keys",
            get(config::api_keys).post(config::create_api_key),
        )
        .route(
            "/tenants/{tenant}/api-keys/{id}",
            delete(config::delete_api_key),
        )
        .route(
            "/tenants/{tenant}/api-keys/{id}/rotate",
            post(config::rotate_api_key),
        )
        .route(
            "/tenants/{tenant}/directories",
            get(config::directories).post(config::create_directory),
        )
        .route(
            "/tenants/{tenant}/directories/{id}",
            put(config::update_directory).delete(config::delete_directory),
        )
        .route(
            "/tenants/{tenant}/pools",
            get(config::pools).post(config::create_pool),
        )
        .route(
            "/tenants/{tenant}/pools/{id}",
            put(config::update_pool).delete(config::delete_pool),
        )
        .route(
            "/tenants/{tenant}/apis",
            get(config::apis).post(config::create_api),
        )
        .route("/tenants/{tenant}/apis/{id}", delete(config::delete_api))
        .route(
            "/tenants/{tenant}/routes",
            get(config::routes).post(config::create_route),
        )
        .route(
            "/tenants/{tenant}/routes/{id}",
            put(config::update_route).delete(config::delete_route),
        )
        .route(
            "/tenants/{tenant}/routes/{id}/crs",
            put(config::set_route_crs),
        )
        .route("/tenants/{tenant}/cache/purge", post(cache::purge))
        .route(
            "/tenants/{tenant}/deployments",
            get(config::deployments).post(config::deploy),
        )
        .route("/tenants/{tenant}/changes", get(config::changes))
        .route("/tenants/{tenant}/changes/discard", post(config::discard))
        .route(
            "/tenants/{tenant}/deployments/{revision}/rollback",
            post(config::rollback),
        )
        .route("/tenants/{tenant}/rollout", get(config::rollout))
        .route("/openapi.json", get(openapi_document))
}

async fn openapi_document() -> axum::Json<serde_json::Value> {
    let mut document = serde_json::to_value(ApiDoc::openapi()).unwrap_or_default();
    if let Some(paths) = document
        .get_mut("paths")
        .and_then(serde_json::Value::as_object_mut)
    {
        let old_paths = std::mem::take(paths);
        for (path, item) in old_paths {
            let Some(suffix) = path.strip_prefix("/api/v1") else {
                paths.insert(path, item);
                continue;
            };
            let canonical_path = format!("/api{suffix}");
            let mut canonical_item = item.clone();
            if let Some(operations) = canonical_item.as_object_mut() {
                for operation in operations
                    .values_mut()
                    .filter_map(serde_json::Value::as_object_mut)
                {
                    let parameters = operation
                        .entry("parameters")
                        .or_insert_with(|| serde_json::Value::Array(Vec::new()));
                    if let Some(parameters) = parameters.as_array_mut() {
                        parameters.push(serde_json::json!({
                            "name": "api-version",
                            "in": "query",
                            "required": true,
                            "schema": { "type": "string", "enum": ["1"] }
                        }));
                    }
                }
            }
            // Keep the legacy entries in the document until the path-based compatibility API is
            // removed, and publish the version-query form beside them.
            paths.insert(path, item);
            paths.insert(canonical_path, canonical_item);
        }
    }
    axum::Json(document)
}

/// Custom firewall rules and named lists of a tenant (draft).
fn firewall_routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/firewall/rules",
            get(firewall::rules).post(firewall::create_rule),
        )
        .route(
            "/tenants/{tenant}/firewall/rules/{id}",
            put(firewall::update_rule).delete(firewall::delete_rule),
        )
        .route(
            "/tenants/{tenant}/firewall/lists",
            get(firewall::lists).post(firewall::create_list),
        )
        .route(
            "/tenants/{tenant}/firewall/lists/{id}",
            put(firewall::update_list).delete(firewall::delete_list),
        )
        .route(
            "/tenants/{tenant}/firewall/waf",
            get(firewall::waf).put(firewall::set_waf),
        )
        .route(
            "/tenants/{tenant}/firewall/simulate",
            post(simulate::simulate),
        )
        .route("/tenants/{tenant}/apis/discovery", get(discovery::list))
        .route(
            "/tenants/{tenant}/apis/discovery/schema",
            get(discovery::schema),
        )
        .route(
            "/tenants/{tenant}/security/scripts",
            get(scripts::inventory),
        )
        .route(
            "/tenants/{tenant}/security-events",
            get(firewall::security_events),
        )
        .route("/tenants/{tenant}/traffic", get(traffic::traffic))
        .route(
            "/tenants/{tenant}/credentials/{credential}/data",
            delete(privacy::erase_credential),
        )
        .route(
            "/tenants/{tenant}/retention",
            get(retention::retention).put(retention::set_retention),
        )
        .route(
            "/tenants/{tenant}/browser/limits",
            get(browser::limits).put(browser::set_limits),
        )
        .route(
            "/tenants/{tenant}/applications/{id}/environments/{environment}/browser/egress",
            get(browser::egress).put(browser::set_egress),
        )
        .route(
            "/tenants/{tenant}/applications/{id}/environments/{environment}/browser/sessions",
            get(browser_live::sessions),
        )
        .route(
            "/tenants/{tenant}/applications/{id}/environments/{environment}/browser/sessions/{session}",
            axum::routing::delete(browser_live::close),
        )
        .route(
            "/tenants/{tenant}/applications/{id}/environments/{environment}/browser/sessions/{session}/live",
            get(browser_live::live),
        )
        .route(
            "/tenants/{tenant}/applications/{id}/environments/{environment}/browser/sessions/{session}/live_url",
            axum::routing::post(browser_live::live_url),
        )
        .route("/browser/live/{token}", get(browser_live::live_signed))
        .route("/tenants/{tenant}/live", get(live::live))
        .route("/tenants/{tenant}/live/ws", get(live::live_ws))
        .route(
            "/tenants/{tenant}/log-exports",
            get(exports::list).post(exports::create),
        )
        .route(
            "/tenants/{tenant}/log-exports/{id}",
            put(exports::update).delete(exports::delete),
        )
}

/// Public PKI endpoints for relying parties: no session, no console origin, cacheable.
fn pki_public_routes() -> Router<AppStateRef> {
    Router::new()
        .route("/pki/ca/{id}", get(pki::ca_pem))
        .route("/pki/crl/{id}", get(pki::crl))
        .route("/pki/ocsp/{id}", post(pki::ocsp_post))
        .route("/pki/ocsp/{id}/{*request}", get(pki::ocsp_get))
}

/// Usage metering and self-hosted developer portal management routes (M13).
fn portal_and_metering_routes() -> Router<AppStateRef> {
    Router::new()
        .route("/tenants/{tenant}/usage", get(metering::summary))
        .route("/tenants/{tenant}/usage/export", get(metering::export))
        .route(
            "/tenants/{tenant}/portal",
            get(portal::get_settings).put(portal::update_settings),
        )
        .route("/tenants/{tenant}/portal/catalog", get(portal::catalog))
        .route(
            "/tenants/{tenant}/portal/apis/{id}/openapi.json",
            get(portal::openapi_spec),
        )
        .route(
            "/tenants/{tenant}/portal/keys",
            get(portal::list_keys).post(portal::create_key),
        )
        .route(
            "/tenants/{tenant}/portal/keys/{id}",
            delete(portal::delete_key),
        )
        .route(
            "/tenants/{tenant}/dns/zones",
            get(dns::list_zones).post(dns::create_zone),
        )
        .route(
            "/tenants/{tenant}/dns/zones/{id}",
            get(dns::get_zone).delete(dns::delete_zone),
        )
        .route(
            "/tenants/{tenant}/dns/zones/{id}/records",
            post(dns::create_record),
        )
        .route(
            "/tenants/{tenant}/dns/zones/{id}/records/{record_id}",
            put(dns::update_record).delete(dns::delete_record),
        )
}

/// The tenant routes of Stream, Realtime, Analytics Engine and Turnstile (ADR-0131, ADR-0154–0156,
/// ADR-0140, ADR-0160).
fn product_routes() -> Router<AppStateRef> {
    stream::routes("/tenants/{tenant}/stream")
        .merge(realtime::routes())
        .merge(realtime_sfu::routes())
        .merge(realtime_kit::routes())
        .merge(analytics_engine::routes())
        .merge(turnstile::routes("/tenants/{tenant}/challenges/widgets"))
        .merge(pipelines::routes("/tenants/{tenant}/pipelines/v1"))
        .merge(iceberg::routes())
        .merge(iceberg::management_routes("/tenants/{tenant}"))
        .merge(iceberg::sql_routes("/tenants/{tenant}"))
        .merge(iceberg::sql_routes("/accounts/{tenant}"))
}

/// Builds the router with all routes, the origin guard and a 64 KiB body limit.
#[allow(clippy::too_many_lines)] // one list of every route group
pub fn router(state: AppStateRef) -> Router {
    let mut api = account_routes()
        .merge(organization_routes())
        .merge(config_routes())
        .merge(portal_and_metering_routes())
        .merge(version_routes())
        .merge(firewall_routes())
        .merge(realms::routes())
        .merge(realm_orgs::routes())
        .merge(realm_attributes::routes())
        .merge(realm_federation::routes())
        .merge(realm_sso::routes())
        .merge(applications::routes())
        .merge(hosting::routes())
        .merge(container_registries::routes())
        .merge(workflows::routes())
        .merge(queues::routes())
        .merge(dispatch::routes())
        .merge(changes::routes())
        .merge(objects::routes())
        .merge(environments::routes())
        .merge(app_dns::routes())
        .merge(app_apis::routes())
        .merge(postgres::routes())
        .merge(storage::routes())
        .merge(bucket_objects::routes())
        .merge(bucket_domains::routes())
        .merge(bucket_policy::routes())
        .merge(advisors::routes())
        .merge(postgres_upgrades::routes())
        .merge(databases::routes())
        .merge(email::routes())
        .merge(email_delivery::routes())
        .merge(email_sending::routes())
        .merge(email_dns::routes())
        .merge(email_onboarding::routes())
        .merge(billing::routes())
        .merge(email_routing::routes())
        .merge(editor::routes())
        .merge(schema::routes())
        .merge(database_branches::routes())
        .merge(transfer::routes())
        .merge(github::tenant_routes())
        .merge(github_oidc::routes())
        .merge(grants::routes())
        .merge(dev_bindings::routes())
        .merge(deletions::routes())
        .merge(product_routes());
    let platform = state.surface == Surface::Platform;
    if platform {
        api = api
            .merge(platform_routes())
            .merge(deletions::platform_routes())
            .merge(platform_login::routes())
            .merge(apps::platform_routes())
            .merge(billing::platform_routes())
            .merge(github::platform_routes())
            .merge(email_mta::platform_routes())
            .merge(apps::routes())
            .merge(mfa::routes());
    } else {
        // Tenant members see their organizations and create them when self-service is on (ADR-0165).
        api = api
            .route(
                "/organizations",
                get(organizations::list).post(organizations::create),
            )
            .merge(registry::routes())
            .merge(cli_login::routes())
            .merge(apps::routes())
            .merge(mfa::routes())
            // Unpaid organizations become read-only (ADR-0110); the platform is never gated.
            .layer(middleware::from_fn_with_state(
                Arc::clone(&state),
                billing::gate,
            ))
            // Suspended for a scheduled deletion (ADR-0164 addendum): 423.
            .layer(middleware::from_fn_with_state(
                Arc::clone(&state),
                deletions::gate,
            ));
    }
    let mut router = Router::new()
        // New canonical management API: resources have stable paths and version is a query value,
        // e.g. `/api/tenants/{tenant}/pools?api-version=1`.
        .nest(
            "/api",
            api.clone()
                .layer(middleware::from_fn(require_api_version))
                .layer(middleware::from_fn_with_state(Arc::clone(&state), guard)),
        )
        // Keep the established path form operational while clients migrate.
        .nest(
            "/api/v1",
            api.layer(middleware::from_fn_with_state(Arc::clone(&state), guard)),
        )
        .merge(Router::new().nest("/api/v1", pki_public_routes()));
    if platform {
        // `opngw login --platform`: the device flow, no credential, no `Origin` (ADR-0089
        // addendum).
        router = router.merge(Router::new().nest("/api/v1", cli_login::platform_public_routes()));
    }
    if !platform {
        // ACME clients of targets use the public API (pki.public_url).
        router = router.merge(crate::acme_server::router());
        // Identity providers of tenants provision people and groups (SCIM).
        router = router.merge(scim::router());
        // Identity providers of directory organizations do the same (ADR-0109).
        router = router.merge(realm_scim::router());
        // Push and installation events of the GitHub App (signed, no session).
        router = router.merge(github::webhook_router());
        // Events of the payment provider (signed, no session; ADR-0110).
        router = router.merge(billing::webhook_router());
        // The TURN credentials API: the key's token authenticates (ADR-0154).
        router = router.merge(realtime::public_router());
        // The Realtime SFU API, authenticated by the app secret (ADR-0155).
        router = router.merge(realtime_sfu::public_router());
        // Meeting participants join with their token (ADR-0156).
        router = router.merge(realtime_kit::public_router());
        // Optional unauthenticated self-hosted developer portal pages.
        router = router.merge(portal::public_router());
        // The command line tool's device login: no credential, no `Origin` (ADR-0089).
        router = router.merge(Router::new().nest("/api/v1", cli_login::public_routes()));
        // GitHub Actions exchange their OIDC ID token: no credential, no `Origin` (ADR-0113).
        router = router.merge(Router::new().nest("/api/v1", github_oidc::public_routes()));
        // Pipelines' HTTP ingest endpoint: the stream decides about credentials (ADR-0159 §2).
        router = router.merge(Router::new().nest("/api/v1", pipelines::public_routes()));
        // The confirmation of an email routing destination (the console posts its token).
        router = router
            .merge(Router::new().nest("/api", email_routing::public_routes()))
            .merge(Router::new().nest("/api/v1", email_routing::public_routes()))
            // One-click unsubscribe of sent mail (RFC 8058): mail clients post without a
            // credential (ADR-0108 §11).
            .merge(Router::new().nest("/api/v1", email_delivery::public_routes()));
    }
    router = stream_routes(router, &state);
    // The app redeems its sign-in code without a credential and without an `Origin`, on the surface
    // whose console approved it (ADR-0078).
    router = router.merge(Router::new().nest("/api/v1", apps::public_routes()));
    // Where the apps find the installation's parts: no credential (ADR-0163 §1).
    router = router.merge(apps::discovery_routes());
    // Readiness for the updater's health gate (ADR-0079 addendum): no credential.
    router = router.route("/readyz", get(updates::ready));
    let challenges = turnstile::host(&state);
    let router = stream_play::on_host(router.layer(DefaultBodyLimit::max(64 * 1024)), state);
    turnstile::on_host(router, challenges)
}

/// The challenges host's own listener (`[hosting.challenges] listen`, ADR-0160): the widget
/// script, its iframe and siteverify, nothing else of the management API. `None` without
/// `[hosting.challenges] host`.
pub fn challenges_host_router(state: AppStateRef) -> Option<Router> {
    turnstile::host_router(state)
}

/// The public realtime API's own listener (`[realtime] listen`, ADR-0155 addendum 2026-12-06): the
/// TURN credentials API, the SFU API, the meeting join WebSocket and the WebSocket of realtime
/// database changes (ADR-0170) under `/realtime/v1`, each with its own credential, and nothing
/// else of the management API.
pub fn realtime_host_router(state: AppStateRef) -> Router {
    Router::new()
        .merge(realtime::public_router())
        .merge(realtime_sfu::public_router())
        .merge(realtime_kit::public_router())
        .merge(crate::realtime_changes::socket::public_router())
        .route("/readyz", get(updates::ready))
        .layer(DefaultBodyLimit::max(1 << 20))
        .with_state(state)
}

/// The Stream host's own listener (`[hosting.stream] listen`, ADR-0131 addendum 2026-12-06): its
/// upload URLs, playback and job API for the gateways, nothing else of the management API. `None`
/// without `[hosting.stream] host`.
pub fn stream_host_router(state: AppStateRef) -> Option<Router> {
    let host = state
        .hosting_config
        .as_ref()?
        .stream
        .as_ref()?
        .host
        .clone()?;
    let router = Router::new()
        .nest(
            "/api/v1",
            stream_upload::public_routes()
                .merge(stream_play::public_routes())
                .merge(stream_jobs::public_routes()),
        )
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(state);
    Some(stream_play::by_host(router, host))
}

/// Stream, Analytics Engine's SQL API and Turnstile's widgets in Cloudflare's paths (ADR-0131 §4,
/// ADR-0140, ADR-0160), so its SDKs work with another base URL; Stream's upload URLs, playback and
/// job API, whose secret or token in the path is the credential; and Turnstile's public paths.
fn stream_routes(router: Router<AppStateRef>, state: &AppStateRef) -> Router<AppStateRef> {
    router
        .nest(
            "/client/v4",
            stream::routes("/accounts/{tenant}/stream")
                .merge(analytics_engine::cloudflare_routes())
                .merge(pipelines::routes("/accounts/{tenant}/pipelines/v1"))
                .merge(turnstile::routes("/accounts/{tenant}/challenges/widgets"))
                .merge(iceberg::management_routes("/accounts/{tenant}"))
                .merge(iceberg::sql_routes("/accounts/{tenant}"))
                .layer(middleware::from_fn_with_state(
                    Arc::clone(state),
                    billing::gate,
                ))
                .layer(middleware::from_fn_with_state(
                    Arc::clone(state),
                    deletions::gate,
                ))
                .layer(middleware::from_fn_with_state(Arc::clone(state), guard)),
        )
        .merge(
            Router::new().nest(
                "/api/v1",
                stream_upload::public_routes()
                    .merge(stream_play::public_routes())
                    .merge(stream_jobs::public_routes())
                    // Turnstile's widget script, iframe and siteverify: no credential (ADR-0160).
                    .merge(turnstile::public_routes()),
            ),
        )
}

#[cfg(test)]
mod busy_tests {
    use super::*;

    #[test]
    fn a_busy_store_answers_503_with_retry_after() {
        let response =
            ApiError::from(StoreError::Database(sqlx::Error::PoolTimedOut)).into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[axum::http::header::RETRY_AFTER], "2");
        let other = ApiError::from(StoreError::Database(sqlx::Error::RowNotFound)).into_response();
        assert_eq!(other.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            other
                .headers()
                .get(axum::http::header::RETRY_AFTER)
                .is_none()
        );
    }
}
