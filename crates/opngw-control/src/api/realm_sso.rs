//! Enterprise SSO of directory organizations (ADR-0109): management by the tenant, the steps a
//! setup link shares with it, opngw as service provider, and the start of sign-ins.

use std::collections::BTreeMap;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use utoipa::ToSchema;
use uuid::Uuid;

use super::realms::find;
use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::audit::{AuditEntry, AuditRecord};
use crate::auth::{self, Token};
use crate::clock;
use crate::domain::Permission;
use crate::realm::Realm;
use crate::realm::org::RoleKind;
use crate::realm::sso::{
    Connection, Domain, Enforcement, GroupRoles, ScimToken, SetupLink, TestResult, check_mapping,
};
use crate::sso::ProviderConfig;
use crate::sso::oidc::{self, AuthRequest};
use crate::sso::saml::CertificateInfo;
use crate::store::{SsoRequest, StoreError, sso_audit_subject};

/// Prefix of setup link tokens.
pub(super) const SETUP_PREFIX: &str = "opngw_ssosetup_";
/// Prefix of SCIM tokens of organizations.
pub(super) const SCIM_PREFIX: &str = "opngw_dscim_";
/// How long a started sign-in waits for the provider.
const REQUEST_MINUTES: i64 = 10;

pub(super) fn routes() -> Router<AppStateRef> {
    let base = "/tenants/{tenant}/realms/{realm}/organizations/{org}/sso";
    Router::new()
        .route("/tenants/{tenant}/realms/{realm}/sso", get(connections))
        .route(base, get(view).put(save).delete(remove))
        .route(&format!("{base}/domains"), post(add_domain))
        .route(&format!("{base}/domains/{{domain}}"), delete(remove_domain))
        .route(
            &format!("{base}/domains/{{domain}}/verify"),
            post(verify_domain),
        )
        .route(&format!("{base}/test"), post(test))
        .route(&format!("{base}/setup-links"), post(create_setup_link))
        .route(
            &format!("{base}/setup-links/{{id}}"),
            delete(delete_setup_link),
        )
        .route(&format!("{base}/scim-tokens"), post(create_scim_token))
        .route(
            &format!("{base}/scim-tokens/{{id}}"),
            delete(delete_scim_token),
        )
        .route(&format!("{base}/audit"), get(audit))
}

// ----------------------------------------------------------------------------- types

/// opngw as service provider of one organization; known before anything is saved.
#[derive(Debug, Serialize, ToSchema)]
pub struct ServiceProvider {
    /// SAML entity id (audience).
    pub entity_id: String,
    /// SAML assertion consumer service (POST binding).
    pub acs_url: String,
    /// SAML metadata (XML).
    pub metadata: String,
    /// OIDC redirect URI to register at the provider.
    pub redirect_uri: String,
}

/// Everything about an organization's SSO.
#[derive(Debug, Serialize, ToSchema)]
pub struct SsoView {
    /// The connection, if one is saved.
    pub connection: Option<Connection>,
    /// What the provider has to know about opngw.
    pub service: ServiceProvider,
    /// Signing certificates of a SAML provider.
    pub certificates: Vec<CertificateInfo>,
    /// The earliest end of validity of those certificates.
    #[serde(with = "time::serde::rfc3339::option")]
    pub certificates_expire_at: Option<OffsetDateTime>,
    /// Claimed domains.
    pub domains: Vec<Domain>,
    /// Base URL of the organization's SCIM server (needs `[pki] public_url`).
    pub scim_url: Option<String>,
    /// SCIM tokens (secrets are shown once).
    pub scim_tokens: Vec<ScimToken>,
    /// Open setup links; only for the tenant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setup_links: Option<Vec<SetupLink>>,
}

/// Create or change the connection. Fields left out keep their value.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConnectionInput {
    /// Name shown to people.
    pub name: String,
    /// Protocol settings.
    pub config: ProviderConfig,
    /// SAML metadata (XML); fills entity id, sign-on URL and certificates.
    pub saml_metadata: Option<String>,
    /// OIDC client secret: absent = keep, empty = remove, otherwise replace.
    pub client_secret: Option<String>,
    /// Use it for discovery and sign-in. A setup link can switch it on after a successful test.
    pub enabled: Option<bool>,
    /// `fallback` or `sso_only` (tenant only).
    pub enforcement: Option<Enforcement>,
    /// Create unknown people of the verified domains (tenant only).
    pub jit: Option<bool>,
    /// Organization roles of every member (tenant only).
    pub default_roles: Option<Vec<String>>,
    /// Group → roles (tenant only).
    pub group_roles: Option<Vec<GroupRoles>>,
    /// Directory attribute key → provider attribute or claim.
    pub attributes: Option<BTreeMap<String, String>>,
}

/// A domain to claim.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DomainInput {
    /// E-mail domain, e.g. `contoso.com`.
    pub domain: String,
}

/// Lifetime of a new setup link.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, default)]
pub struct SetupLinkInput {
    /// Hours, 1 to 168 (default 72).
    pub hours: Option<i64>,
}

/// A new setup link; the link is shown once.
#[derive(Debug, Serialize, ToSchema)]
pub struct SetupLinkCreated {
    /// The link for the customer's IT.
    pub link: String,
    /// Its metadata.
    #[serde(flatten)]
    pub setup_link: SetupLink,
}

/// A new SCIM token.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ScimTokenInput {
    /// Name, e.g. "Okta".
    pub name: String,
    /// Lifetime in days, 1 to 365 (default 365).
    pub days: Option<i64>,
}

/// A new SCIM token; the secret is shown once.
#[derive(Debug, Serialize, ToSchema)]
pub struct ScimTokenCreated {
    /// Bearer token for the provider.
    pub token: String,
    /// Where the provider sends it.
    pub scim_url: Option<String>,
    /// Its metadata.
    #[serde(flatten)]
    pub info: ScimToken,
}

/// Where the browser goes for a test sign-in.
#[derive(Debug, Serialize, ToSchema)]
pub struct TestStarted {
    /// Address on the directory's domain that starts the test (10 minutes).
    pub link: String,
}

/// A page of connections of a directory.
#[derive(Debug, Serialize, ToSchema)]
pub struct ConnectionPage {
    /// Connections, by name.
    pub connections: Vec<ConnectionSummary>,
    /// How many there are.
    pub total: i64,
}

/// A connection with what needs attention.
#[derive(Debug, Serialize, ToSchema)]
pub struct ConnectionSummary {
    /// The connection.
    #[serde(flatten)]
    pub connection: Connection,
    /// The earliest end of validity of its certificates.
    #[serde(with = "time::serde::rfc3339::option")]
    pub certificates_expire_at: Option<OffsetDateTime>,
}

/// Page of a list.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[serde(default)]
pub struct Page {
    /// Entries to skip.
    pub offset: i64,
    /// At most this many (default 50, at most 200).
    pub limit: Option<i64>,
}

/// Page of the audit records.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[serde(default)]
pub struct AuditPage {
    /// Only records before this sequence number (the next page).
    pub before: Option<i64>,
    /// At most this many (default 50, at most 200).
    pub limit: Option<i64>,
}

// ----------------------------------------------------------------------------- who changes

/// Who changes an organization's SSO.
pub(super) enum Editor<'a> {
    /// The tenant (console or management token).
    Tenant(&'a Authed),
    /// The customer's IT with a setup link.
    Setup(Uuid),
}

impl Editor<'_> {
    const fn tenant(&self) -> bool {
        matches!(self, Self::Tenant(_))
    }

    /// An audit entry about the organization's SSO.
    pub(super) fn entry(
        &self,
        state_org: Uuid,
        tenant: Uuid,
        org: Uuid,
        action: &'static str,
    ) -> AuditEntry {
        let entry = match self {
            Self::Tenant(authed) => {
                AuditEntry::new(Some(authed.actor.user.id), action, sso_audit_subject(org))
            }
            Self::Setup(link) => AuditEntry::new(None, action, sso_audit_subject(org))
                .before(serde_json::json!({ "setup_link": link })),
        };
        entry.org(state_org).tenant(tenant)
    }
}

/// An audit entry by the system (sign-ins, SCIM).
pub(super) async fn system_entry(
    state: &AppState,
    realm: &Realm,
    org: Uuid,
    action: &'static str,
) -> ApiResult<AuditEntry> {
    let owner = owner(state, realm).await?;
    Ok(AuditEntry::new(None, action, sso_audit_subject(org))
        .org(owner)
        .tenant(realm.tenant_id))
}

/// The opngw organization that owns the directory's tenant.
pub(super) async fn owner(state: &AppState, realm: &Realm) -> ApiResult<Uuid> {
    Ok(state
        .store
        .tenant(realm.tenant_id)
        .await?
        .ok_or_else(ApiError::not_found)?
        .organization_id)
}

// ----------------------------------------------------------------------------- shared steps

/// opngw as service provider for an organization of a directory.
pub(super) fn service(realm: &Realm, org: Uuid) -> ServiceProvider {
    let entity_id = format!("{}/sso/saml/{org}", realm.issuer);
    let acs_url = format!("{}/sso/saml/acs", realm.issuer);
    ServiceProvider {
        metadata: opngw_saml::metadata::write(&entity_id, &acs_url),
        entity_id,
        acs_url,
        redirect_uri: format!("{}/sso/callback", realm.issuer),
    }
}

/// Base URL of an organization's SCIM server.
pub(super) fn scim_url(state: &AppState, org: Uuid) -> Option<String> {
    state
        .pki_public_url
        .as_ref()
        .map(|url| format!("{url}/scim/v2/directory/{org}"))
}

/// A provider URL: HTTPS, or HTTP to loopback in development (`[login] allow_localhost`).
pub(super) fn allowed_url(state: &AppState, url: &str) -> bool {
    url::Url::parse(url).is_ok_and(|url| match url.scheme() {
        "https" => url.username().is_empty() && url.password().is_none(),
        "http" => {
            state.login.allow_localhost
                && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
        }
        _ => false,
    })
}

/// The organization of a directory.
pub(super) async fn organization(state: &AppState, realm: &Realm, org: Uuid) -> ApiResult<()> {
    state
        .realm_orgs
        .realm_org(realm.id, org)
        .await?
        .map(|_| ())
        .ok_or_else(ApiError::not_found)
}

/// The organization's SSO for the tenant or a setup link.
pub(super) async fn sso_view(
    state: &AppState,
    realm: &Realm,
    org: Uuid,
    tenant: bool,
) -> ApiResult<SsoView> {
    let connection = state.realm_sso.sso_connection(org).await?.map(|(c, _)| c);
    let certificates = connection
        .as_ref()
        .map_or_else(Vec::new, Connection::certificates);
    Ok(SsoView {
        certificates_expire_at: certificates.iter().map(|c| c.not_after).min(),
        certificates,
        connection,
        service: service(realm, org),
        domains: state.realm_sso.sso_domains(org).await?,
        scim_url: scim_url(state, org),
        scim_tokens: state.realm_sso.realm_scim_tokens(org).await?,
        setup_links: if tenant {
            Some(state.realm_sso.setup_links(org).await?)
        } else {
            None
        },
    })
}

fn secret_context(id: Uuid) -> String {
    format!("realm-sso-secret:{id}")
}

/// Organization roles of a directory by name.
async fn role_ids(state: &AppState, realm: Uuid) -> ApiResult<BTreeMap<String, Uuid>> {
    Ok(state
        .realm_orgs
        .realm_roles(realm)
        .await?
        .into_iter()
        .filter(|r| r.kind == RoleKind::Organization)
        .map(|r| (r.name, r.id))
        .collect())
}

/// Resolves role names (unknown ones are skipped).
pub(super) async fn resolve_roles(
    state: &AppState,
    realm: Uuid,
    names: &[String],
) -> ApiResult<Vec<Uuid>> {
    let ids = role_ids(state, realm).await?;
    Ok(names.iter().filter_map(|n| ids.get(n).copied()).collect())
}

/// Creates or changes the connection.
#[allow(clippy::too_many_lines)] // one check per field, in order
pub(super) async fn save_connection(
    state: &AppState,
    realm: &Realm,
    org: Uuid,
    editor: &Editor<'_>,
    mut input: ConnectionInput,
) -> ApiResult<SsoView> {
    organization(state, realm, org).await?;
    let name = input.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(ApiError::bad_request("name must have 1 to 64 characters"));
    }
    if !editor.tenant()
        && (input.enforcement.is_some()
            || input.jit.is_some()
            || input.default_roles.is_some()
            || input.group_roles.is_some())
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "enforcement, provisioning and roles are set by the tenant",
        ));
    }
    if let ProviderConfig::Saml(config) = &mut input.config {
        if let Some(xml) = input
            .saml_metadata
            .as_deref()
            .filter(|x| !x.trim().is_empty())
        {
            let metadata = opngw_saml::metadata::read(xml)
                .map_err(|e| ApiError::bad_request(format!("metadata: {e}")))?;
            config.entity_id = metadata.entity_id;
            config.sso_url = metadata.sso_url;
            config.certificates = metadata.certificates;
        }
        config.normalize();
    }
    input.config.validate().map_err(ApiError::bad_request)?;
    let url = match &input.config {
        ProviderConfig::Oidc(c) => &c.issuer,
        ProviderConfig::Saml(c) => &c.sso_url,
    };
    if !allowed_url(state, url) {
        return Err(ApiError::bad_request(format!("{url:?} must use https")));
    }
    let existing = state.realm_sso.sso_connection(org).await?.map(|(c, _)| c);
    let id = existing.as_ref().map_or_else(Uuid::now_v7, |c| c.id);
    let keep = |c: &Connection| c.clone();
    let mut connection = existing.as_ref().map_or_else(
        || Connection {
            id,
            realm_id: realm.id,
            org_id: org,
            name: name.clone(),
            config: input.config.clone(),
            has_secret: false,
            enabled: false,
            enforcement: Enforcement::Fallback,
            jit: false,
            default_roles: Vec::new(),
            group_roles: Vec::new(),
            attributes: BTreeMap::new(),
            last_test: None,
            last_sign_in_at: None,
            created_at: clock::now(),
            updated_at: clock::now(),
        },
        keep,
    );
    connection.name = name;
    connection.config = input.config;
    if let Some(enforcement) = input.enforcement {
        connection.enforcement = enforcement;
    }
    if let Some(jit) = input.jit {
        connection.jit = jit;
    }
    if let Some(roles) = input.default_roles {
        connection.default_roles = roles;
    }
    if let Some(groups) = input.group_roles {
        connection.group_roles = groups;
    }
    if let Some(attributes) = input.attributes {
        connection.attributes = attributes;
    }
    check_mapping(
        &mut connection.default_roles,
        &mut connection.group_roles,
        &connection.attributes,
    )
    .map_err(ApiError::bad_request)?;
    let roles = role_ids(state, realm.id).await?;
    if let Some(unknown) = connection
        .default_roles
        .iter()
        .chain(connection.group_roles.iter().flat_map(|g| g.roles.iter()))
        .find(|r| !roles.contains_key(*r))
    {
        return Err(ApiError::bad_request(format!(
            "{unknown:?} is not a role of organizations in this directory"
        )));
    }
    let keys: Vec<String> = state
        .realm_attributes
        .realm_attributes(realm.id)
        .await?
        .into_iter()
        .map(|a| a.key)
        .collect();
    if let Some(unknown) = connection.attributes.keys().find(|k| !keys.contains(k)) {
        return Err(ApiError::bad_request(format!(
            "{unknown:?} is not an attribute of this directory"
        )));
    }
    if let Some(enabled) = input.enabled {
        let tested = connection.last_test.as_ref().is_some_and(|t| t.ok);
        if enabled && !connection.enabled && !editor.tenant() && !tested {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "test_first",
                "run a successful test sign-in before switching the connection on",
            ));
        }
        connection.enabled = enabled;
    }
    let secret = match input.client_secret.as_deref().map(str::trim) {
        None => None,
        Some("") => Some(None),
        Some(secret) => {
            let vault = state.vault.as_ref().ok_or_else(|| {
                ApiError::bad_request(
                    "storing client secrets needs [pki] master_key in control.toml",
                )
            })?;
            Some(Some(vault.seal(&secret_context(id), secret.as_bytes())?))
        }
    };
    let owner = owner(state, realm).await?;
    let mut shown = connection.clone();
    shown.last_test = None;
    let audit = editor
        .entry(owner, realm.tenant_id, org, "realm_sso.save")
        .after(serde_json::json!({ "connection": shown }));
    state
        .realm_sso
        .save_sso_connection(&connection, secret, audit)
        .await?;
    sso_view(state, realm, org, editor.tenant()).await
}

/// Claims a domain for the organization.
pub(super) async fn claim_domain(
    state: &AppState,
    realm: &Realm,
    org: Uuid,
    editor: &Editor<'_>,
    input: &DomainInput,
) -> ApiResult<Domain> {
    organization(state, realm, org).await?;
    let domain = crate::domains::normalize(&input.domain)
        .ok_or_else(|| ApiError::bad_request("not a domain"))?;
    let token = Token::generate().secret;
    let owner = owner(state, realm).await?;
    let audit = editor
        .entry(owner, realm.tenant_id, org, "realm_sso.domain_add")
        .after(serde_json::json!({ "domain": domain }));
    state
        .realm_sso
        .add_sso_domain(realm.id, org, &domain, &token, audit)
        .await?;
    Ok(Domain::new(domain, &token, None, clock::now()))
}

fn domain_param(domain: &str) -> ApiResult<String> {
    crate::domains::normalize(domain).ok_or_else(ApiError::not_found)
}

/// Looks for the TXT record of a claimed domain.
pub(super) async fn check_domain(
    state: &AppState,
    realm: &Realm,
    org: Uuid,
    editor: &Editor<'_>,
    domain: &str,
) -> ApiResult<Domain> {
    let domain = domain_param(domain)?;
    let token = state
        .realm_sso
        .sso_domain_token(org, &domain)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let (name, value) = (
        crate::domains::record_name(&domain),
        crate::domains::record_value(&token),
    );
    // Installation trust (ADR-0115 §5): no lookup below a trusted suffix.
    let trusted = crate::domains::trusted_by(&domain, &state.trusted_domains);
    if trusted.is_none() && !super::dns_records::txt_found(state, &name, &value).await? {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "not_found",
            format!("no TXT record {name} = \"{value}\" yet (DNS changes can take a while)"),
        ));
    }
    let owner = owner(state, realm).await?;
    let audit = editor
        .entry(owner, realm.tenant_id, org, "realm_sso.domain_verify")
        .after(serde_json::json!({ "domain": domain,
            "verified_by": trusted.map(|s| format!("installation trust (suffix {s})")) }));
    match state.realm_sso.verify_sso_domain(org, &domain, audit).await {
        Ok(()) => {}
        Err(StoreError::Conflict) => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "conflict",
                "another organization of this directory has verified this domain",
            ));
        }
        Err(e) => return Err(e.into()),
    }
    state
        .realm_sso
        .sso_domains(org)
        .await?
        .into_iter()
        .find(|d| d.domain == domain)
        .ok_or_else(ApiError::not_found)
}

/// Gives up a domain.
pub(super) async fn drop_domain(
    state: &AppState,
    realm: &Realm,
    org: Uuid,
    editor: &Editor<'_>,
    domain: &str,
) -> ApiResult<StatusCode> {
    let domain = domain_param(domain)?;
    let owner = owner(state, realm).await?;
    let audit = editor
        .entry(owner, realm.tenant_id, org, "realm_sso.domain_remove")
        .before(serde_json::json!({ "domain": domain }));
    state
        .realm_sso
        .delete_sso_domain(org, &domain, audit)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Starts a test sign-in: a link on the directory's domain that binds the browser and sends it
/// on to the provider.
pub(super) async fn start_test(
    state: &AppState,
    realm: &Realm,
    org: Uuid,
) -> ApiResult<TestStarted> {
    let (connection, _) = state
        .realm_sso
        .sso_connection(org)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let state_token = Token::generate();
    let browser = Token::generate();
    let request = SsoRequest {
        connection: connection.id,
        request: None,
        nonce: oidc::random(),
        verifier: oidc::random(),
        test: true,
        identity: None,
        expires_at: clock::now() + Duration::minutes(REQUEST_MINUTES),
    };
    state
        .realm_sso
        .start_sso(realm.id, &state_token.hash, &browser.hash, &request)
        .await?;
    Ok(TestStarted {
        link: format!(
            "{}/sso/test?state={}&key={}",
            realm.issuer, state_token.secret, browser.secret
        ),
    })
}

/// A new pending sign-in for this browser.
pub(super) fn new_request(connection: &Connection, request: Option<Uuid>) -> SsoRequest {
    SsoRequest {
        connection: connection.id,
        request,
        nonce: oidc::random(),
        verifier: oidc::random(),
        test: false,
        identity: None,
        expires_at: clock::now() + Duration::minutes(REQUEST_MINUTES),
    }
}

/// OIDC discovery of a connection, with every endpoint checked.
pub(super) async fn discover(
    state: &AppState,
    config: &crate::sso::OidcConfig,
) -> ApiResult<oidc::Discovery> {
    let unreachable = || ApiError::unavailable("the identity provider is not reachable");
    if !allowed_url(state, &config.issuer) {
        return Err(unreachable());
    }
    let discovery = state.oidc.discover(config).await.map_err(|e| {
        tracing::info!(error = %e, "SSO discovery failed");
        unreachable()
    })?;
    if [
        &discovery.authorization_endpoint,
        &discovery.token_endpoint,
        &discovery.jwks_uri,
    ]
    .into_iter()
    .any(|address| !allowed_url(state, address))
    {
        return Err(unreachable());
    }
    Ok(discovery)
}

/// SAML request id of a pending sign-in (an XML name cannot start with a digit).
pub(super) fn saml_request_id(request: &SsoRequest) -> String {
    format!("_{}", request.nonce)
}

/// Where the browser is sent to sign in at the provider.
pub(super) async fn authorization_url(
    state: &AppState,
    realm: &Realm,
    connection: &Connection,
    request: &SsoRequest,
    state_secret: &str,
    login_hint: &str,
) -> ApiResult<String> {
    let service = service(realm, connection.org_id);
    match &connection.config {
        ProviderConfig::Oidc(config) => {
            let discovery = discover(state, config).await?;
            let auth = AuthRequest {
                redirect_uri: &service.redirect_uri,
                state: state_secret,
                nonce: &request.nonce,
                verifier: &request.verifier,
                login_hint,
            };
            oidc::authorization_url(&discovery, config, &auth)
                .map_err(|_| ApiError::unavailable("the identity provider is not reachable"))
        }
        ProviderConfig::Saml(config) => {
            if !allowed_url(state, &config.sso_url) {
                return Err(ApiError::unavailable(
                    "the identity provider is not reachable",
                ));
            }
            let message = opngw_saml::authn_request(
                &saml_request_id(request),
                clock::now(),
                &config.sso_url,
                &service.entity_id,
                &service.acs_url,
            );
            let mut url = url::Url::parse(&config.sso_url)
                .map_err(|_| ApiError::unavailable("the identity provider is not reachable"))?;
            url.query_pairs_mut()
                .append_pair("SAMLRequest", &opngw_saml::redirect_parameter(&message))
                .append_pair("RelayState", state_secret);
            Ok(url.into())
        }
    }
}

/// The client secret of an OIDC connection.
pub(super) fn open_secret(
    state: &AppState,
    connection: &Connection,
    sealed: Option<&[u8]>,
) -> ApiResult<Option<String>> {
    let Some(sealed) = sealed else {
        return Ok(None);
    };
    let vault = state
        .vault
        .as_ref()
        .ok_or_else(|| ApiError::unavailable("no vault"))?;
    let secret = vault.open(&secret_context(connection.id), sealed)?;
    String::from_utf8(secret)
        .map(Some)
        .map_err(|e| ApiError::internal(&e))
}

/// Stores the outcome of a test sign-in.
pub(super) async fn record_test(
    state: &AppState,
    realm: &Realm,
    connection: &Connection,
    result: TestResult,
) -> ApiResult<()> {
    let text = serde_json::to_string(&result).map_err(|e| ApiError::internal(&e))?;
    state.realm_sso.set_sso_test(connection.id, &text).await?;
    let audit = system_entry(state, realm, connection.org_id, "realm_sso.tested")
        .await?
        .after(serde_json::json!({ "ok": result.ok, "error": result.error }));
    state.store.record_audit(audit).await?;
    Ok(())
}

/// Creates a SCIM token for the organization.
pub(super) async fn new_scim_token(
    state: &AppState,
    realm: &Realm,
    org: Uuid,
    editor: &Editor<'_>,
    input: &ScimTokenInput,
) -> ApiResult<ScimTokenCreated> {
    organization(state, realm, org).await?;
    let name = input.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(ApiError::bad_request("name must have 1 to 64 characters"));
    }
    let days = input.days.unwrap_or(365);
    if !(1..=365).contains(&days) {
        return Err(ApiError::bad_request("days must be 1 to 365"));
    }
    let secret = format!("{SCIM_PREFIX}{}", Token::generate().secret);
    let now = clock::now();
    let info = ScimToken {
        id: Uuid::now_v7(),
        name,
        created_at: now,
        expires_at: now + Duration::days(days),
        last_used_at: None,
    };
    let owner = owner(state, realm).await?;
    let audit = editor
        .entry(owner, realm.tenant_id, org, "realm_scim.token_create")
        .after(
            serde_json::json!({ "id": info.id, "name": info.name, "expires_at": info.expires_at }),
        );
    state
        .realm_sso
        .create_realm_scim_token(realm.id, org, &info, &auth::hash_token(&secret), audit)
        .await?;
    Ok(ScimTokenCreated {
        token: secret,
        scim_url: scim_url(state, org),
        info,
    })
}

// ----------------------------------------------------------------------------- tenant API

async fn tenant_scope(
    state: &AppState,
    authed: &Authed,
    tenant: Uuid,
    realm: Uuid,
    org: Uuid,
    write: bool,
) -> ApiResult<Realm> {
    let permission = if write {
        Permission::MembersManage
    } else {
        Permission::ConfigRead
    };
    let (_, realm) = find(state, authed, tenant, realm, Some(permission)).await?;
    organization(state, &realm, org).await?;
    Ok(realm)
}

/// SSO connections of a directory, by name, with the earliest certificate expiry.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realms/{realm}/sso", tag = "user directories",
    params(("tenant" = Uuid, Path), ("realm" = Uuid, Path), Page),
    responses((status = 200, body = ConnectionPage)))]
pub async fn connections(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm)): Path<(Uuid, Uuid)>,
    Query(page): Query<Page>,
) -> ApiResult<Json<ConnectionPage>> {
    let (_, realm) = find(&state, &authed, tenant, realm, Some(Permission::ConfigRead)).await?;
    let (offset, limit) = (page.offset.max(0), page.limit.unwrap_or(50).clamp(1, 200));
    let (connections, total) = state
        .realm_sso
        .sso_connections(realm.id, offset, limit)
        .await?;
    Ok(Json(ConnectionPage {
        connections: connections
            .into_iter()
            .map(|connection| ConnectionSummary {
                certificates_expire_at: connection.certificates_expire_at(),
                connection,
            })
            .collect(),
        total,
    }))
}

/// The organization's SSO: connection, service provider settings, domains, tokens, links.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realms/{realm}/organizations/{org}/sso",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("org" = Uuid, Path)), responses((status = 200, body = SsoView)))]
pub async fn view(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, org)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<Json<SsoView>> {
    let realm = tenant_scope(&state, &authed, tenant, realm, org, false).await?;
    Ok(Json(sso_view(&state, &realm, org, true).await?))
}

/// Creates or changes the organization's connection.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/realms/{realm}/organizations/{org}/sso",
    tag = "user directories", request_body = ConnectionInput, params(("tenant" = Uuid, Path),
    ("realm" = Uuid, Path), ("org" = Uuid, Path)),
    responses((status = 200, body = SsoView), (status = 400, body = super::ErrorBody)))]
pub async fn save(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, org)): Path<(Uuid, Uuid, Uuid)>,
    Json(input): Json<ConnectionInput>,
) -> ApiResult<Json<SsoView>> {
    let realm = tenant_scope(&state, &authed, tenant, realm, org, true).await?;
    Ok(Json(
        save_connection(&state, &realm, org, &Editor::Tenant(&authed), input).await?,
    ))
}

/// Deletes the connection; linked people's SSO sessions end, domains and SCIM stay.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/realms/{realm}/organizations/{org}/sso",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("org" = Uuid, Path)), responses((status = 204)))]
pub async fn remove(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, org)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let realm = tenant_scope(&state, &authed, tenant, realm, org, true).await?;
    let owner = owner(&state, &realm).await?;
    let audit = Editor::Tenant(&authed).entry(owner, tenant, org, "realm_sso.delete");
    state.realm_sso.delete_sso_connection(org, audit).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Claims a domain; answers the TXT record to create.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/realms/{realm}/organizations/{org}/sso/domains",
    tag = "user directories", request_body = DomainInput, params(("tenant" = Uuid, Path),
    ("realm" = Uuid, Path), ("org" = Uuid, Path)), responses((status = 201, body = Domain)))]
pub async fn add_domain(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, org)): Path<(Uuid, Uuid, Uuid)>,
    Json(input): Json<DomainInput>,
) -> ApiResult<(StatusCode, Json<Domain>)> {
    let realm = tenant_scope(&state, &authed, tenant, realm, org, true).await?;
    let domain = claim_domain(&state, &realm, org, &Editor::Tenant(&authed), &input).await?;
    Ok((StatusCode::CREATED, Json(domain)))
}

/// Looks for the TXT record and marks the domain verified.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/realms/{realm}/organizations/{org}/sso/domains/{domain}/verify",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("org" = Uuid, Path), ("domain" = String, Path)),
    responses((status = 200, body = Domain), (status = 409, body = super::ErrorBody),
              (status = 422, body = super::ErrorBody)))]
pub async fn verify_domain(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, org, domain)): Path<(Uuid, Uuid, Uuid, String)>,
) -> ApiResult<Json<Domain>> {
    let realm = tenant_scope(&state, &authed, tenant, realm, org, true).await?;
    Ok(Json(
        check_domain(&state, &realm, org, &Editor::Tenant(&authed), &domain).await?,
    ))
}

/// Gives up a domain.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/realms/{realm}/organizations/{org}/sso/domains/{domain}",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("org" = Uuid, Path), ("domain" = String, Path)), responses((status = 204)))]
pub async fn remove_domain(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, org, domain)): Path<(Uuid, Uuid, Uuid, String)>,
) -> ApiResult<StatusCode> {
    let realm = tenant_scope(&state, &authed, tenant, realm, org, true).await?;
    drop_domain(&state, &realm, org, &Editor::Tenant(&authed), &domain).await
}

/// Starts a test sign-in: open the link in a browser. No session or account is created; the
/// outcome is stored as `last_test`.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/realms/{realm}/organizations/{org}/sso/test",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("org" = Uuid, Path)), responses((status = 200, body = TestStarted)))]
pub async fn test(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, org)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<Json<TestStarted>> {
    let realm = tenant_scope(&state, &authed, tenant, realm, org, true).await?;
    Ok(Json(start_test(&state, &realm, org).await?))
}

/// Creates a setup link for the customer's IT (shown once).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/realms/{realm}/organizations/{org}/sso/setup-links",
    tag = "user directories", request_body = SetupLinkInput, params(("tenant" = Uuid, Path),
    ("realm" = Uuid, Path), ("org" = Uuid, Path)), responses((status = 201, body = SetupLinkCreated)))]
pub async fn create_setup_link(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, org)): Path<(Uuid, Uuid, Uuid)>,
    input: Option<Json<SetupLinkInput>>,
) -> ApiResult<(StatusCode, Json<SetupLinkCreated>)> {
    let realm = tenant_scope(&state, &authed, tenant, realm, org, true).await?;
    let hours = input.and_then(|Json(i)| i.hours).unwrap_or(72);
    if !(1..=168).contains(&hours) {
        return Err(ApiError::bad_request("hours must be 1 to 168"));
    }
    let secret = format!("{SETUP_PREFIX}{}", Token::generate().secret);
    let now = clock::now();
    let link = SetupLink {
        id: Uuid::now_v7(),
        created_at: now,
        expires_at: now + Duration::hours(hours),
    };
    let owner = owner(&state, &realm).await?;
    let audit = Editor::Tenant(&authed)
        .entry(owner, tenant, org, "realm_sso.setup_link_create")
        .after(serde_json::json!({ "id": link.id, "expires_at": link.expires_at }));
    state
        .realm_sso
        .create_setup_link(
            realm.id,
            org,
            &link,
            &auth::hash_token(&secret),
            Some(authed.actor.user.id),
            audit,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(SetupLinkCreated {
            link: format!("{}/sso-setup?token={secret}", realm.issuer),
            setup_link: link,
        }),
    ))
}

/// Revokes a setup link.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/realms/{realm}/organizations/{org}/sso/setup-links/{id}",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("org" = Uuid, Path), ("id" = Uuid, Path)), responses((status = 204)))]
pub async fn delete_setup_link(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, org, id)): Path<(Uuid, Uuid, Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let realm = tenant_scope(&state, &authed, tenant, realm, org, true).await?;
    let owner = owner(&state, &realm).await?;
    let audit = Editor::Tenant(&authed)
        .entry(owner, tenant, org, "realm_sso.setup_link_delete")
        .before(serde_json::json!({ "id": id }));
    state.realm_sso.delete_setup_link(org, id, audit).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Creates a SCIM token for the organization's provider (shown once).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/realms/{realm}/organizations/{org}/sso/scim-tokens",
    tag = "user directories", request_body = ScimTokenInput, params(("tenant" = Uuid, Path),
    ("realm" = Uuid, Path), ("org" = Uuid, Path)), responses((status = 201, body = ScimTokenCreated)))]
pub async fn create_scim_token(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, org)): Path<(Uuid, Uuid, Uuid)>,
    Json(input): Json<ScimTokenInput>,
) -> ApiResult<(StatusCode, Json<ScimTokenCreated>)> {
    let realm = tenant_scope(&state, &authed, tenant, realm, org, true).await?;
    let created = new_scim_token(&state, &realm, org, &Editor::Tenant(&authed), &input).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

/// Revokes a SCIM token.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/realms/{realm}/organizations/{org}/sso/scim-tokens/{id}",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("org" = Uuid, Path), ("id" = Uuid, Path)), responses((status = 204)))]
pub async fn delete_scim_token(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, org, id)): Path<(Uuid, Uuid, Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let realm = tenant_scope(&state, &authed, tenant, realm, org, true).await?;
    let owner = owner(&state, &realm).await?;
    let audit = Editor::Tenant(&authed)
        .entry(owner, tenant, org, "realm_scim.token_delete")
        .before(serde_json::json!({ "id": id }));
    state
        .realm_sso
        .delete_realm_scim_token(org, id, audit)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Audit trail of the organization's SSO and SCIM, newest first.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realms/{realm}/organizations/{org}/sso/audit",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("org" = Uuid, Path), AuditPage), responses((status = 200, body = Vec<AuditRecord>)))]
pub async fn audit(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, org)): Path<(Uuid, Uuid, Uuid)>,
    Query(page): Query<AuditPage>,
) -> ApiResult<Json<Vec<AuditRecord>>> {
    tenant_scope(&state, &authed, tenant, realm, org, false).await?;
    Ok(Json(
        state
            .realm_sso
            .sso_audit(
                tenant,
                org,
                page.before,
                page.limit.unwrap_or(50).clamp(1, 200),
            )
            .await?,
    ))
}
