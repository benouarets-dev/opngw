//! Public listener certificates via ACME (PLAN §7.1).

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use opngw_core::config::normalize_host;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::clock;
use crate::domain::{Permission, Scope};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::dns;
use crate::gateway::DnsDeclaration;
use crate::store::{
    Challenge, DnsProviderRecord, EabKey, ManagedDnsRecord, PublicCert, StoreError,
};

/// Maximum number of names per certificate.
const MAX_HOSTS: usize = 20;

/// A public listener certificate.
#[derive(Debug, Serialize, ToSchema)]
pub struct PublicCertificate {
    /// Id.
    pub id: Uuid,
    /// DNS names.
    pub hosts: Vec<String>,
    /// `pending`, `valid` or `failed`.
    pub status: String,
    /// Expiry once issued.
    #[serde(with = "time::serde::rfc3339::option")]
    pub not_after: Option<OffsetDateTime>,
    /// Last failure (a valid certificate stays in use).
    pub last_error: Option<String>,
    /// Creation time.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// `http-01`, `tls-alpn-01` or `dns-01`.
    pub challenge: String,
    /// DNS provider (DNS-01).
    pub dns_provider_id: Option<Uuid>,
}

impl From<PublicCert> for PublicCertificate {
    fn from(c: PublicCert) -> Self {
        Self {
            id: c.id,
            hosts: c.hosts,
            status: c.status,
            not_after: c.not_after,
            last_error: c.last_error,
            created_at: c.created_at,
            challenge: c.challenge.as_str().to_owned(),
            dns_provider_id: c.dns_provider_id,
        }
    }
}

/// Request for a public certificate.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PublicCertificateRequest {
    /// DNS names; each must be the host of one of the tenant's routes. `*.example.com` (DNS-01
    /// only) needs a route host directly below `example.com` or the route host `*.example.com`.
    pub hosts: Vec<String>,
    /// `http-01` (default), `tls-alpn-01` or `dns-01`.
    #[serde(default)]
    pub challenge: Option<String>,
    /// DNS provider of the tenant (required for `dns-01`).
    #[serde(default)]
    pub dns_provider_id: Option<Uuid>,
}

/// Whether a requested name is covered by the tenant's route hosts.
fn covered(name: &str, route_hosts: &[&str]) -> bool {
    match name.strip_prefix("*.") {
        None => route_hosts.contains(&name),
        Some(base) => route_hosts
            .iter()
            .any(|h| *h == name || h.split_once('.').is_some_and(|(_, parent)| parent == base)),
    }
}

async fn tenant_scope(
    state: &AppStateRef,
    authed: &Authed,
    tenant: Uuid,
) -> ApiResult<(Uuid, Scope)> {
    let t = state
        .store
        .tenant(tenant)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let scope = Scope::Tenant {
        org: t.organization_id,
        tenant,
    };
    if !authed.actor.can(Permission::ConfigRead, scope) {
        return Err(ApiError::not_found());
    }
    Ok((t.organization_id, scope))
}

/// Public certificates of a tenant.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/public-certificates", tag = "acme",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = Vec<PublicCertificate>)))]
pub async fn list(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Vec<PublicCertificate>>> {
    tenant_scope(&state, &authed, tenant).await?;
    let certs = state.acme.tenant_public_certs(tenant).await?;
    Ok(Json(certs.into_iter().map(Into::into).collect()))
}

/// Requests a certificate from the ACME CA; it is ordered in the background and distributed to
/// all gateways once issued.
///
/// Only hosts of the tenant's own routes are accepted: every tenant's domains point at the same
/// gateways, so a successful HTTP-01 validation alone does not prove which tenant owns a name.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/public-certificates", tag = "acme",
    request_body = PublicCertificateRequest, params(("tenant" = Uuid, Path)),
    responses((status = 202, body = PublicCertificate)))]
pub async fn create(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<PublicCertificateRequest>,
) -> ApiResult<Response> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    if !state.acme_enabled {
        return Err(ApiError::bad_request(
            "no [acme] section in control.toml: the ACME client is disabled",
        ));
    }
    let mut hosts = Vec::new();
    for host in &input.hosts {
        let host = normalize_host(host.trim())
            .ok_or_else(|| ApiError::bad_request("invalid host name"))?;
        if !host.contains('.') {
            return Err(ApiError::bad_request("host names must be fully qualified"));
        }
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    if hosts.is_empty() || hosts.len() > MAX_HOSTS {
        return Err(ApiError::bad_request(
            "between 1 and 20 host names are required",
        ));
    }
    super::reserved::check_tenant(&state, tenant, hosts.iter().map(String::as_str)).await?;
    let challenge = match input.challenge.as_deref() {
        None => Challenge::Http01,
        Some(name) => Challenge::parse(name).ok_or_else(|| {
            ApiError::bad_request("challenge must be http-01, tls-alpn-01 or dns-01")
        })?,
    };
    if challenge != Challenge::Dns01 && hosts.iter().any(|h| h.starts_with("*.")) {
        return Err(ApiError::bad_request(
            "wildcard names need the dns-01 challenge",
        ));
    }
    let dns_provider_id = match (challenge, input.dns_provider_id) {
        (Challenge::Dns01, Some(id)) => {
            state
                .acme
                .dns_provider(id)
                .await?
                .filter(|p| p.tenant_id == tenant)
                .ok_or_else(|| ApiError::bad_request("unknown DNS provider"))?;
            Some(id)
        }
        (Challenge::Dns01, None) => {
            return Err(ApiError::bad_request("dns-01 needs a DNS provider"));
        }
        (_, Some(_)) => {
            return Err(ApiError::bad_request(
                "a DNS provider is only used with dns-01",
            ));
        }
        (_, None) => None,
    };
    let routes = state.config.routes(tenant).await?;
    // Sign-in domains count once they are proven (ADR-0048).
    let realms = state.realms.realms(tenant).await?;
    let mut route_hosts: Vec<&str> = routes.iter().filter_map(|r| r.host.as_deref()).collect();
    route_hosts.extend(
        realms
            .iter()
            .filter(|r| r.domain_verified_at.is_some())
            .map(|r| r.domain.as_str()),
    );
    if let Some(foreign) = hosts.iter().find(|h| !covered(h, &route_hosts)) {
        return Err(ApiError::bad_request(format!(
            "{foreign} is neither the host of a route nor a proven sign-in domain of this tenant"
        )));
    }
    let cert = PublicCert {
        id: Uuid::now_v7(),
        tenant_id: Some(tenant),
        hosts,
        status: "pending".into(),
        chain_pem: None,
        sealed_key: None,
        not_before: None,
        not_after: None,
        last_error: None,
        attempted_at: None,
        created_at: clock::now(),
        challenge,
        dns_provider_id,
    };
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "public_certificate.request",
        format!("public_certificate:{}", cert.id),
    )
    .org(org)
    .tenant(tenant)
    .after(serde_json::json!({ "hosts": cert.hosts, "challenge": challenge.as_str() }));
    state.acme.create_public_cert(&cert, entry).await?;
    state.acme_wake.notify_one();
    Ok((StatusCode::ACCEPTED, Json(PublicCertificate::from(cert))).into_response())
}

/// Deletes a certificate; gateways fall back to their default certificate for its hosts.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/public-certificates/{id}", tag = "acme",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)), responses((status = 204)))]
pub async fn delete(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "public_certificate.delete",
        format!("public_certificate:{id}"),
    )
    .org(org)
    .tenant(tenant);
    state.acme.delete_public_cert(tenant, id, entry).await?;
    super::republish(&state, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ----------------------------------------------------------------------------- internal ACME server

/// An external account binding key (the HMAC key is shown once on creation).
#[derive(Debug, Serialize, ToSchema)]
pub struct EabKeyInfo {
    /// Key id (`--eab-kid`).
    pub id: Uuid,
    /// Display name.
    pub name: String,
    /// Creation time.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// The application environment the key is bound to (ADR-0162 §3); absent for a tenant key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    /// A rotated key stays valid until then.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub retire_at: Option<OffsetDateTime>,
}

impl From<EabKey> for EabKeyInfo {
    fn from(k: EabKey) -> Self {
        let (application_id, environment) = k
            .environment
            .map_or((None, None), |(a, e)| (Some(a), Some(e)));
        Self {
            id: k.id,
            name: k.name,
            created_at: k.created_at,
            application_id,
            environment,
            retire_at: k.retire_at,
        }
    }
}

/// Internal ACME server of a tenant.
#[derive(Debug, Serialize, ToSchema)]
pub struct AcmeServerInfo {
    /// Directory URL for ACME clients; `None` without `pki.public_url`.
    pub directory: Option<String>,
    /// Binding keys.
    pub eab_keys: Vec<EabKeyInfo>,
}

/// A new binding key.
#[derive(Debug, Serialize, ToSchema)]
pub struct CreatedEabKey {
    /// Key.
    pub key: EabKeyInfo,
    /// HMAC key, base64url (`--eab-hmac-key`); shown once.
    pub hmac_key: String,
    /// Directory URL.
    pub directory: Option<String>,
}

/// Request for a binding key.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EabKeyRequest {
    /// Display name (e.g. the target or team).
    pub name: String,
}

fn directory_url(state: &AppStateRef, tenant: Uuid) -> Option<String> {
    state
        .pki_public_url
        .as_ref()
        .map(|b| format!("{b}/acme/{tenant}/directory"))
}

/// Internal ACME server: directory URL and binding keys.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/acme-server", tag = "acme",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = AcmeServerInfo)))]
pub async fn server_info(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<AcmeServerInfo>> {
    tenant_scope(&state, &authed, tenant).await?;
    let eab_keys = state
        .acme_server
        .eab_keys(tenant)
        .await?
        .into_iter()
        .map(EabKeyInfo::from)
        .collect();
    Ok(Json(AcmeServerInfo {
        directory: directory_url(&state, tenant),
        eab_keys,
    }))
}

/// Creates a binding key for ACME clients of targets.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/acme-server/eab-keys", tag = "acme",
    request_body = EabKeyRequest, params(("tenant" = Uuid, Path)),
    responses((status = 201, body = CreatedEabKey)))]
pub async fn create_eab_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<EabKeyRequest>,
) -> ApiResult<Response> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let name = input.name.trim().to_owned();
    if name.is_empty() || name.len() > 64 {
        return Err(ApiError::bad_request("name must have 1 to 64 characters"));
    }
    let vault = state.vault.as_ref().ok_or_else(|| {
        ApiError::bad_request("no [pki] section in control.toml: the PKI is disabled")
    })?;
    let mut secret = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut secret)
        .map_err(|_| ApiError::bad_request("no randomness"))?;
    let id = Uuid::now_v7();
    let key = EabKey {
        id,
        tenant_id: tenant,
        name,
        sealed_key: vault.seal(&format!("acme-eab:{id}"), &secret)?,
        created_at: clock::now(),
        created_by: Some(authed.actor.user.id),
        environment: None,
        retire_at: None,
    };
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "acme_eab_key.create",
        format!("acme_eab_key:{id}"),
    )
    .org(org)
    .tenant(tenant)
    .after(serde_json::json!({ "name": key.name }));
    state.acme_server.create_eab_key(&key, entry).await?;
    let body = CreatedEabKey {
        key: EabKeyInfo::from(key),
        hmac_key: URL_SAFE_NO_PAD.encode(secret),
        directory: directory_url(&state, tenant),
    };
    Ok((StatusCode::CREATED, Json(body)).into_response())
}

/// The ACME key of an application environment (ADR-0162 §3): never its HMAC, which reaches only
/// the environment's components with `acme: true`.
#[derive(Debug, Serialize, ToSchema)]
pub struct EnvironmentAcmeKey {
    /// The internal ACME server's directory (`OPNGW_ACME_DIRECTORY`).
    pub directory: Option<String>,
    /// The current key first, then rotated keys still in their grace.
    pub keys: Vec<EabKeyInfo>,
}

/// Rotation of an environment's ACME key.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RotateAcmeKey {
    /// Deploy the environment again at once, so its components get the new key; otherwise they
    /// get it with the next deployment. The old key stays valid for 24 hours either way.
    #[serde(default)]
    pub restart: bool,
}

/// The rotated key.
#[derive(Debug, Serialize, ToSchema)]
pub struct RotatedAcmeKey {
    /// The new key (its HMAC is not shown).
    pub key: EabKeyInfo,
    /// When the previous key stops working.
    #[serde(with = "time::serde::rfc3339")]
    pub previous_retire_at: OffsetDateTime,
    /// The deployment that passes the new key, with `restart`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment_id: Option<Uuid>,
}

/// How long a rotated environment key keeps working.
const ROTATION_GRACE: time::Duration = time::Duration::hours(24);

/// The ACME key of an application environment.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/acme-key",
    tag = "acme",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path)),
    responses((status = 200, body = EnvironmentAcmeKey)))]
pub async fn environment_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<Json<EnvironmentAcmeKey>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
    super::browser::application_of(&state, tenant, id).await?;
    let now = clock::now();
    let keys = state
        .acme_server
        .environment_eab_keys(id, &environment)
        .await?
        .into_iter()
        .filter(|k| k.valid_at(now))
        .map(EabKeyInfo::from)
        .collect();
    Ok(Json(EnvironmentAcmeKey {
        directory: directory_url(&state, tenant),
        keys,
    }))
}

/// Rotates an environment's ACME key: a new key for the components with `acme: true`; the
/// previous one keeps working for 24 hours, then it and its accounts are removed.
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/acme-key/rotate",
    tag = "acme", request_body = RotateAcmeKey,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path)),
    responses((status = 200, body = RotatedAcmeKey), (status = 409, body = super::ErrorBody)))]
pub async fn rotate_environment_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment)): Path<(Uuid, Uuid, String)>,
    input: Option<Json<RotateAcmeKey>>,
) -> ApiResult<Json<RotatedAcmeKey>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let input = input.map_or_else(RotateAcmeKey::default, |Json(i)| i);
    if input.restart {
        authed.require(Permission::ConfigDeploy, scope)?;
    }
    super::browser::application_of(&state, tenant, id).await?;
    let current = state
        .acme_server
        .environment_eab_keys(id, &environment)
        .await?
        .into_iter()
        .find(|k| k.retire_at.is_none())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "no_acme_key",
                "the environment has no ACME key: deploy it with a component that has acme: true",
            )
        })?;
    let vault = state.vault.as_ref().ok_or_else(|| {
        ApiError::bad_request("no [pki] section in control.toml: the PKI is disabled")
    })?;
    let actor = authed.actor.user.id;
    let (key, hmac) =
        crate::provision::new_environment_key(vault, tenant, (id, &environment), Some(actor))
            .map_err(super::hosting::prepare_error)?;
    let subject = format!("application:{id}");
    let audit = |action: &'static str| {
        AuditEntry::new(Some(actor), action, subject.clone())
            .org(org)
            .tenant(tenant)
    };
    crate::provision::store_acme_secret(&state, vault, (id, &environment), &hmac, &audit)
        .await
        .map_err(super::hosting::prepare_error)?;
    let previous_retire_at = clock::now() + ROTATION_GRACE;
    state
        .acme_server
        .replace_environment_eab_key(
            &key,
            Some(previous_retire_at),
            audit("acme_eab_key.rotate").after(serde_json::json!({
                "environment": environment,
                "id": key.id,
                "previous": current.id,
                "previous_retire_at": clock::format(previous_retire_at),
            })),
        )
        .await?;
    let deployment_id = if input.restart {
        Some(
            super::hosting::redeploy_environment(
                &state,
                (tenant, id),
                &environment,
                "ACME key rotated",
            )
            .await?,
        )
    } else {
        None
    };
    Ok(Json(RotatedAcmeKey {
        key: EabKeyInfo::from(key),
        previous_retire_at,
        deployment_id,
    }))
}

/// Revokes an environment's ACME keys at once: they and their accounts are removed, and so is
/// the key in the environment's secrets. The next deployment makes a new key if a component
/// still has `acme: true`; certificates already issued stay valid until revoked under
/// certificates.
#[utoipa::path(delete,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/acme-key",
    tag = "acme",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path)),
    responses((status = 204), (status = 404, body = super::ErrorBody)))]
pub async fn revoke_environment_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    super::browser::application_of(&state, tenant, id).await?;
    let entry = |action: &'static str| {
        AuditEntry::new(
            Some(authed.actor.user.id),
            action,
            format!("application:{id}"),
        )
        .org(org)
        .tenant(tenant)
        .after(serde_json::json!({ "environment": environment }))
    };
    let removed = state
        .acme_server
        .delete_environment_eab_keys(id, &environment, Some(entry("acme_eab_key.revoke")))
        .await?;
    if removed == 0 {
        return Err(ApiError::not_found());
    }
    match state
        .hosting
        .delete_app_secret(
            id,
            &environment,
            crate::provision::ACME_SECRET,
            entry("application.secret.delete"),
        )
        .await
    {
        Ok(()) | Err(crate::store::StoreError::NotFound) => {}
        Err(e) => return Err(e.into()),
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Deletes a binding key; accounts created with it stop working.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/acme-server/eab-keys/{id}", tag = "acme",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)), responses((status = 204)))]
pub async fn delete_eab_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "acme_eab_key.delete",
        format!("acme_eab_key:{id}"),
    )
    .org(org)
    .tenant(tenant);
    state.acme_server.delete_eab_key(tenant, id, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A DNS provider (credentials are never returned).
#[derive(Debug, Serialize, ToSchema)]
pub struct DnsProvider {
    /// Id.
    pub id: Uuid,
    /// Name.
    pub name: String,
    /// `cloudflare`, `hetzner`, `technitium` or `webhook`.
    pub kind: String,
    /// Webhook or Technitium URL.
    pub url: Option<String>,
    /// Wait before validation, in seconds.
    pub propagation_seconds: u64,
    /// Creation time.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

impl TryFrom<DnsProviderRecord> for DnsProvider {
    type Error = ApiError;

    fn try_from(p: DnsProviderRecord) -> Result<Self, ApiError> {
        let settings: dns::Settings = serde_json::from_value(p.settings)
            .map_err(|_| ApiError::unavailable("invalid DNS provider settings"))?;
        Ok(Self {
            id: p.id,
            name: p.name,
            kind: p.kind,
            url: settings.url,
            propagation_seconds: settings.propagation_seconds,
            created_at: p.created_at,
        })
    }
}

/// New DNS provider.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsProviderRequest {
    /// Name, unique in the tenant.
    pub name: String,
    /// `cloudflare`, `hetzner`, `technitium` or `webhook`.
    pub kind: String,
    /// Webhook base URL (must start with a prefix allowed in `[acme] dns_webhooks`) or
    /// Technitium base URL (a prefix allowed in `[dns.technitium] allowed_urls`).
    #[serde(default)]
    pub url: Option<String>,
    /// Cloudflare, Hetzner or Technitium API token, or webhook bearer token (optional for
    /// webhooks).
    #[serde(default)]
    pub secret: String,
    /// Seconds to wait for propagation before validation (default 30, at most 600).
    #[serde(default)]
    pub propagation_seconds: Option<u64>,
}

/// Read-only preview of a public deployment hostname in a configured DNS provider.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsRecordPreviewRequest {
    /// A name the tenant owns (ADR-0115): a route or application host, a name under a verified
    /// domain of the tenant or its organization, or the tenant's own pending
    /// `_opngw-verification.<host>` record. Deployment DNS declarations take route hosts only.
    pub name: String,
    /// `A`, `AAAA`, `CNAME`, `TXT`, `MX`, `SRV`, `CAA` or `NS` (deployment DNS declarations:
    /// `A`, `AAAA`, `CNAME`).
    pub kind: String,
    /// The value in zone-file form: an address, a host, the TXT text, `10 mail.example.com`
    /// (MX), `10 5 5060 sip.example.com` (SRV), `0 issue "letsencrypt.org"` (CAA).
    pub content: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsDeclarationInput {
    pub dns_provider_id: Uuid,
    pub name: String,
    pub kind: String,
    pub content: String,
}

/// Reads the editable public DNS declarations of a tenant.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/dns-declarations", tag = "acme",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = Vec<DnsDeclaration>)))]
pub async fn dns_declarations(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Vec<DnsDeclaration>>> {
    tenant_scope(&state, &authed, tenant).await?;
    Ok(Json(state.config.dns_declarations(tenant).await?))
}

/// Replaces the editable declarations. This changes no provider records.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/dns-declarations", tag = "acme",
    request_body = Vec<DnsDeclarationInput>, params(("tenant" = Uuid, Path)),
    responses((status = 200, body = Vec<DnsDeclaration>)))]
pub async fn save_dns_declarations(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<Vec<DnsDeclarationInput>>,
) -> ApiResult<Json<Vec<DnsDeclaration>>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    if input.len() > 25 {
        return Err(ApiError::bad_request(
            "at most 25 DNS records may be declared",
        ));
    }
    let routes = state.config.routes(tenant).await?;
    let mut seen = std::collections::HashSet::new();
    let mut providers = std::collections::HashSet::new();
    let mut declarations = Vec::with_capacity(input.len());
    for item in input {
        let (name, content) = normalize_managed_dns_input(&DnsRecordPreviewRequest {
            name: item.name,
            kind: item.kind.clone(),
            content: item.content,
        })?;
        if !routes
            .iter()
            .any(|route| route.host.as_deref() == Some(&name))
        {
            return Err(ApiError::bad_request(
                "DNS name is not an exact tenant route host",
            ));
        }
        if !seen.insert((item.dns_provider_id, name.clone(), item.kind.clone())) {
            return Err(ApiError::bad_request("duplicate DNS name and type"));
        }
        providers.insert(item.dns_provider_id);
        declarations.push(DnsDeclaration {
            dns_provider_id: item.dns_provider_id,
            name,
            kind: item.kind,
            content,
        });
    }
    for provider_id in providers {
        state
            .acme
            .dns_provider(provider_id)
            .await?
            .filter(|provider| provider.tenant_id == tenant && dns::manages_records(&provider.kind))
            .ok_or_else(|| {
                ApiError::bad_request(
                    "DNS provider must be a Cloudflare, Hetzner or Technitium provider of this tenant",
                )
            })?;
    }
    if declarations.iter().any(|a| {
        declarations.iter().any(|b| {
            a.dns_provider_id == b.dns_provider_id
                && a.name == b.name
                && a.kind != b.kind
                && (a.kind == "CNAME" || b.kind == "CNAME")
        })
    }) {
        return Err(ApiError::bad_request(
            "CNAME cannot share a name with another record type",
        ));
    }
    state
        .config
        .save_dns_declarations(
            tenant,
            &declarations,
            AuditEntry::new(
                Some(authed.actor.user.id),
                "dns_declarations.save",
                format!("tenant:{tenant}"),
            )
            .org(org)
            .tenant(tenant)
            .after(serde_json::json!({"records": declarations.len()})),
        )
        .await?;
    Ok(Json(declarations))
}

/// Reads the DNS declarations captured with a deployed revision.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/deployments/{revision}/dns-declarations", tag = "acme",
    params(("tenant" = Uuid, Path), ("revision" = i64, Path)),
    responses((status = 200, body = Vec<DnsDeclaration>)))]
pub async fn deployment_dns_declarations(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, revision)): Path<(Uuid, i64)>,
) -> ApiResult<Json<Vec<DnsDeclaration>>> {
    tenant_scope(&state, &authed, tenant).await?;
    state
        .config
        .deployment_config(tenant, revision)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(
        state
            .config
            .deployment_dns_declarations(tenant, revision)
            .await?,
    ))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DnsRecordPreview {
    pub name: String,
    pub kind: String,
    pub content: String,
    /// `create`, `exists`, or `conflict`. No provider change is made.
    pub action: String,
    /// Record types currently present at this name; values stay private.
    pub existing_types: Vec<String>,
}

fn normalize_managed_dns_input(input: &DnsRecordPreviewRequest) -> ApiResult<(String, String)> {
    let name = normalize_host(input.name.trim())
        .filter(|name| name.contains('.') && !name.starts_with("*."))
        .ok_or_else(|| ApiError::bad_request("name must be a fully qualified route host"))?;
    let content = match input.kind.as_str() {
        "A" => input
            .content
            .parse::<std::net::Ipv4Addr>()
            .map(|address| address.to_string())
            .map_err(|_| ApiError::bad_request("A content must be an IPv4 address"))?,
        "AAAA" => input
            .content
            .parse::<std::net::Ipv6Addr>()
            .map(|address| address.to_string())
            .map_err(|_| ApiError::bad_request("AAAA content must be an IPv6 address"))?,
        "CNAME" => normalize_host(input.content.trim_end_matches('.'))
            .filter(|target| target.contains('.') && !target.starts_with("*."))
            .ok_or_else(|| ApiError::bad_request("CNAME content must be a fully qualified host"))?,
        _ => {
            return Err(ApiError::bad_request(
                "managed DNS supports only A, AAAA and CNAME",
            ));
        }
    };
    Ok((name, content))
}

struct DeploymentDnsRuntime<'a> {
    store: &'a dyn crate::store::Store,
    config: &'a dyn crate::store::ConfigStore,
    acme: &'a dyn crate::store::AcmeStore,
    vault: Option<&'a opngw_pki::vault::Vault>,
    api_base: &'a str,
    technitium_urls: &'a [String],
}

impl<'a> DeploymentDnsRuntime<'a> {
    fn from_state(state: &'a super::AppState, api_base: &'a str) -> Self {
        Self {
            store: state.store.as_ref(),
            config: state.config.as_ref(),
            acme: state.acme.as_ref(),
            vault: state.vault.as_deref(),
            api_base,
            technitium_urls: &state.dns_technitium,
        }
    }
}

pub(super) async fn record_provider(
    state: &super::AppState,
    tenant: Uuid,
    id: Uuid,
) -> ApiResult<dns::Provider> {
    record_provider_with_runtime(
        &DeploymentDnsRuntime::from_state(state, dns::CLOUDFLARE_API),
        tenant,
        id,
    )
    .await
}

async fn record_provider_with_runtime(
    runtime: &DeploymentDnsRuntime<'_>,
    tenant: Uuid,
    id: Uuid,
) -> ApiResult<dns::Provider> {
    let record = runtime
        .acme
        .dns_provider(id)
        .await?
        .filter(|provider| provider.tenant_id == tenant)
        .ok_or_else(ApiError::not_found)?;
    if !dns::manages_records(&record.kind) {
        return Err(ApiError::bad_request(
            "this DNS provider cannot manage records",
        ));
    }
    let vault = runtime
        .vault
        .ok_or_else(|| ApiError::unavailable("DNS provider vault is unavailable"))?;
    let secret = vault
        .open(&format!("dns-provider:{id}"), &record.sealed_secret)
        .map_err(|_| ApiError::unavailable("cannot open DNS provider credential"))?;
    let secret = String::from_utf8(secret)
        .map_err(|_| ApiError::unavailable("invalid DNS provider credential"))?;
    let settings: dns::Settings = serde_json::from_value(record.settings)
        .map_err(|_| ApiError::unavailable("invalid DNS provider settings"))?;
    dns::Provider::new(
        &record.kind,
        &settings,
        secret,
        runtime.api_base,
        runtime.technitium_urls,
    )
    .map_err(ApiError::unavailable)
}

#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/dns-providers/{id}/records/preview", tag = "acme",
    request_body = DnsRecordPreviewRequest,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = DnsRecordPreview)))]
pub async fn preview_dns_record(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<DnsRecordPreviewRequest>,
) -> ApiResult<Json<DnsRecordPreview>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let checked = super::dns_records::check_record(&state, tenant, org, &input).await?;
    let (name, kind, content) = (
        checked.name.clone(),
        checked.value.kind().to_owned(),
        checked.value.canonical(),
    );
    let provider = record_provider(&state, tenant, id).await?;
    let client = dns::Client::default();
    super::dns_records::check_zone(&provider, &client, &name, &kind).await?;
    let records = provider.records_at(&client, &name).await.map_err(|_| {
        ApiError::unavailable("cannot read DNS records; check provider token and zone")
    })?;
    let existing_types = records
        .iter()
        .map(|record| record.kind.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    Ok(Json(DnsRecordPreview {
        action: dns::preview_action_in(&kind, &content, &records, true)
            .as_str()
            .to_owned(),
        name,
        kind,
        content,
        existing_types,
    }))
}

/// A caller-supplied DNS declaration for one already deployed revision. This preview does not
/// persist a declaration or apply changes to a provider.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DeploymentDnsPlanRequest {
    pub dns_provider_id: Uuid,
    pub records: Vec<DnsRecordPreviewRequest>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DeploymentDnsPlanEntry {
    pub name: String,
    pub kind: String,
    pub content: String,
    /// `create`, `unchanged`, `update`, `delete`, `unmanaged`, `pending`, or `conflict`.
    pub action: String,
    pub managed_record_id: Option<Uuid>,
    /// Only types are exposed; external record values remain private.
    pub existing_types: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DeploymentDnsPlan {
    pub revision: i64,
    pub dns_provider_id: Uuid,
    pub records: Vec<DeploymentDnsPlanEntry>,
}

/// Reads a deployed revision and the provider's current records to show a DNS diff. No DNS
/// mutation occurs and no unowned record is adopted.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/deployments/{revision}/dns/preview", tag = "acme",
    request_body = DeploymentDnsPlanRequest,
    params(("tenant" = Uuid, Path), ("revision" = i64, Path)),
    responses((status = 200, body = DeploymentDnsPlan)))]
pub async fn preview_deployment_dns(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, revision)): Path<(Uuid, i64)>,
    Json(input): Json<DeploymentDnsPlanRequest>,
) -> ApiResult<Json<DeploymentDnsPlan>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let runtime = DeploymentDnsRuntime::from_state(&state, dns::CLOUDFLARE_API);
    Ok(Json(
        build_deployment_dns_plan(&runtime, tenant, revision, input).await?,
    ))
}

async fn build_deployment_dns_plan(
    runtime: &DeploymentDnsRuntime<'_>,
    tenant: Uuid,
    revision: i64,
    input: DeploymentDnsPlanRequest,
) -> ApiResult<DeploymentDnsPlan> {
    if input.records.is_empty() || input.records.len() > 25 {
        return Err(ApiError::bad_request(
            "declare between 1 and 25 DNS records",
        ));
    }
    let routing = runtime
        .config
        .deployment_config(tenant, revision)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let provider = record_provider_with_runtime(runtime, tenant, input.dns_provider_id).await?;
    let managed = runtime.acme.managed_dns_records(tenant).await?;
    let client = dns::Client::default();
    let mut seen = std::collections::HashSet::new();
    let mut fetched = std::collections::HashMap::new();
    let mut entries = Vec::with_capacity(input.records.len());
    for declaration in &input.records {
        let (name, content) = normalize_managed_dns_input(declaration)?;
        if !routing
            .routes
            .iter()
            .any(|route| route.host.as_deref() == Some(&name))
        {
            return Err(ApiError::bad_request(
                "DNS name is not a host in this deployed revision",
            ));
        }
        if !seen.insert((name.clone(), declaration.kind.clone())) {
            return Err(ApiError::bad_request(
                "duplicate DNS name and type in deployment plan",
            ));
        }
        if !fetched.contains_key(&name) {
            let records = provider.records_at(&client, &name).await.map_err(|_| {
                ApiError::unavailable("cannot read DNS records; check provider token and zone")
            })?;
            fetched.insert(name.clone(), records);
        }
        let records: &Vec<dns::ExternalRecord> = &fetched[&name];
        let owned = managed.iter().find(|record| {
            record.dns_provider_id == input.dns_provider_id
                && record.name == name
                && record.kind == declaration.kind
        });
        let mut action = dns::deployment_dns_action(
            &declaration.kind,
            &content,
            records,
            owned.map(plan_ownership),
        );
        if let Some(record) =
            owned.filter(|record| record.state == "active" && record.pending_action.is_none())
        {
            let zone = provider
                .zone_for_name(&client, &name)
                .await
                .map_err(|_| ApiError::unavailable("cannot resolve the DNS provider zone"))?;
            if record.remote_zone_id.as_deref() != Some(&zone) {
                action = dns::DeploymentDnsAction::Conflict;
            }
        }
        let existing_types = records
            .iter()
            .map(|record| record.kind.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        entries.push(DeploymentDnsPlanEntry {
            name,
            kind: declaration.kind.clone(),
            content,
            action: action.as_str().into(),
            managed_record_id: owned.map(|record| record.id),
            existing_types,
        });
    }
    // A CNAME cannot coexist with an A/AAAA declaration at the same name.
    for entry in &mut entries {
        if seen.iter().any(|(name, kind)| {
            name == &entry.name && kind != &entry.kind && (kind == "CNAME" || entry.kind == "CNAME")
        }) {
            entry.action = "conflict".into();
        }
    }
    Ok(DeploymentDnsPlan {
        revision,
        dns_provider_id: input.dns_provider_id,
        records: entries,
    })
}

/// Reads the declarations captured with a revision and compares them with the previous revision.
/// A missing target declaration is a delete candidate only for a still-owned provider record.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/deployments/{revision}/dns/preview", tag = "acme",
    params(("tenant" = Uuid, Path), ("revision" = i64, Path)),
    responses((status = 200, body = Vec<DeploymentDnsPlan>)))]
pub async fn preview_saved_deployment_dns(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, revision)): Path<(Uuid, i64)>,
) -> ApiResult<Json<Vec<DeploymentDnsPlan>>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    if !authed.actor.can(Permission::ConfigWrite, scope) {
        authed.require(Permission::ConfigDeploy, scope)?;
    }
    let runtime = DeploymentDnsRuntime::from_state(&state, dns::CLOUDFLARE_API);
    Ok(Json(
        compute_saved_deployment_dns_plans(&runtime, tenant, revision).await?,
    ))
}

async fn compute_saved_deployment_dns_plans(
    runtime: &DeploymentDnsRuntime<'_>,
    tenant: Uuid,
    revision: i64,
) -> ApiResult<Vec<DeploymentDnsPlan>> {
    runtime
        .config
        .deployment_config(tenant, revision)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let saved = runtime
        .config
        .deployment_dns_declarations(tenant, revision)
        .await?;
    let previous = if revision > 1 {
        runtime
            .config
            .deployment_dns_declarations(tenant, revision - 1)
            .await?
    } else {
        Vec::new()
    };
    let target_keys = saved
        .iter()
        .map(|record| {
            (
                record.dns_provider_id,
                record.name.clone(),
                record.kind.clone(),
            )
        })
        .collect::<std::collections::HashSet<_>>();
    let mut grouped = std::collections::BTreeMap::<Uuid, Vec<DnsRecordPreviewRequest>>::new();
    for record in saved {
        grouped
            .entry(record.dns_provider_id)
            .or_default()
            .push(DnsRecordPreviewRequest {
                name: record.name,
                kind: record.kind,
                content: record.content,
            });
    }
    let mut plans = std::collections::BTreeMap::new();
    for (dns_provider_id, records) in grouped {
        plans.insert(
            dns_provider_id,
            build_deployment_dns_plan(
                runtime,
                tenant,
                revision,
                DeploymentDnsPlanRequest {
                    dns_provider_id,
                    records,
                },
            )
            .await?,
        );
    }
    append_removal_candidates(
        runtime,
        tenant,
        revision,
        &previous,
        &target_keys,
        &mut plans,
    )
    .await?;
    Ok(plans.into_values().collect())
}

async fn append_removal_candidates(
    runtime: &DeploymentDnsRuntime<'_>,
    tenant: Uuid,
    revision: i64,
    previous: &[crate::gateway::DnsDeclaration],
    target_keys: &std::collections::HashSet<(Uuid, String, String)>,
    plans: &mut std::collections::BTreeMap<Uuid, DeploymentDnsPlan>,
) -> ApiResult<()> {
    let removed: Vec<&crate::gateway::DnsDeclaration> = previous
        .iter()
        .filter(|old| {
            !target_keys.contains(&(old.dns_provider_id, old.name.clone(), old.kind.clone()))
        })
        .collect();
    if removed.is_empty() {
        return Ok(());
    }
    let managed = runtime.acme.managed_dns_records(tenant).await?;
    let client = dns::Client::default();
    let mut providers = std::collections::HashMap::<Uuid, dns::Provider>::new();
    let mut fetched = std::collections::HashMap::<(Uuid, String), Vec<dns::ExternalRecord>>::new();
    let mut zones = std::collections::HashMap::<(Uuid, String), String>::new();

    for old in removed {
        let owned = managed.iter().find(|record| {
            record.dns_provider_id == old.dns_provider_id
                && record.name == old.name
                && record.kind == old.kind
        });
        let mut existing_types = Vec::new();
        let action = if let Some(record) = owned.filter(|record| {
            record.state == "active"
                && record.pending_action.is_none()
                && record.remote_record_id.is_some()
        }) {
            let provider =
                cached_provider(runtime, tenant, old.dns_provider_id, &mut providers).await?;
            let cache_key = (old.dns_provider_id, old.name.clone());
            if !fetched.contains_key(&cache_key) {
                let records = provider.records_at(&client, &old.name).await.map_err(|_| {
                    ApiError::unavailable("cannot read DNS records; check provider token and zone")
                })?;
                fetched.insert(cache_key.clone(), records);
            }
            let records = &fetched[&cache_key];
            existing_types = records
                .iter()
                .map(|item| item.kind.clone())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            let mut action = dns::deployment_dns_removal_action(
                &old.kind,
                &old.content,
                records,
                Some(plan_ownership(record)),
            );
            if action == dns::DeploymentDnsAction::Delete {
                if !zones.contains_key(&cache_key) {
                    let zone = provider
                        .zone_for_name(&client, &old.name)
                        .await
                        .map_err(|_| {
                            ApiError::unavailable("cannot resolve the DNS provider zone")
                        })?;
                    zones.insert(cache_key.clone(), zone);
                }
                if record.remote_zone_id.as_deref() != Some(zones[&cache_key].as_str()) {
                    action = dns::DeploymentDnsAction::Conflict;
                }
            }
            action
        } else {
            dns::deployment_dns_removal_action(
                &old.kind,
                &old.content,
                &[],
                owned.map(plan_ownership),
            )
        };
        plans
            .entry(old.dns_provider_id)
            .or_insert_with(|| DeploymentDnsPlan {
                revision,
                dns_provider_id: old.dns_provider_id,
                records: Vec::new(),
            })
            .records
            .push(DeploymentDnsPlanEntry {
                name: old.name.clone(),
                kind: old.kind.clone(),
                content: old.content.clone(),
                action: action.as_str().into(),
                managed_record_id: owned.map(|record| record.id),
                existing_types,
            });
    }
    Ok(())
}

/// Request options for applying conflict-free DNS entries of a deployed revision.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DeploymentDnsApplyRequest {
    /// Must be explicitly `true` to remove opngw-owned records omitted from this revision.
    /// When `false` (default), planned `delete` entries are reported as `skipped`.
    #[serde(default)]
    pub allow_deletes: bool,
}

#[derive(Debug, Clone, Serialize, ToSchema, PartialEq, Eq)]
pub struct DeploymentDnsApplyEntry {
    pub dns_provider_id: Uuid,
    pub name: String,
    pub kind: String,
    pub content: String,
    /// Action planned before execution (`create`, `unchanged`, `update`, `delete`, `unmanaged`,
    /// `pending`, or `conflict`).
    pub planned_action: String,
    /// Execution outcome (`created`, `updated`, `deleted`, `unchanged`, `skipped`, `conflict`, or
    /// `failed`).
    pub status: String,
    pub managed_record_id: Option<Uuid>,
    /// Machine-readable reason when `status` is `skipped`, `conflict`, or `failed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Default, Clone, Serialize, ToSchema, PartialEq, Eq)]
pub struct DeploymentDnsApplySummary {
    pub created: usize,
    pub updated: usize,
    pub deleted: usize,
    pub unchanged: usize,
    pub skipped: usize,
    pub conflicts: usize,
    pub failed: usize,
}

impl DeploymentDnsApplySummary {
    fn tally(&mut self, status: &str) {
        match status {
            "created" => self.created += 1,
            "updated" => self.updated += 1,
            "deleted" => self.deleted += 1,
            "unchanged" => self.unchanged += 1,
            "conflict" => self.conflicts += 1,
            "failed" => self.failed += 1,
            _ => self.skipped += 1,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DeploymentDnsApplyResult {
    pub revision: i64,
    pub allow_deletes: bool,
    pub summary: DeploymentDnsApplySummary,
    pub entries: Vec<DeploymentDnsApplyEntry>,
}

/// Explicitly applies conflict-free DNS changes for a deployed revision and records an audit
/// summary. Conflicting, unowned, or in-flight entries are never mutated; owned deletions run
/// only when `allow_deletes` is `true`.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/deployments/{revision}/dns/apply", tag = "acme",
    request_body = DeploymentDnsApplyRequest,
    params(("tenant" = Uuid, Path), ("revision" = i64, Path)),
    responses((status = 200, body = DeploymentDnsApplyResult)))]
pub async fn apply_saved_deployment_dns(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, revision)): Path<(Uuid, i64)>,
    input: Option<Json<DeploymentDnsApplyRequest>>,
) -> ApiResult<Json<DeploymentDnsApplyResult>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let allow_deletes = input.is_some_and(|Json(body)| body.allow_deletes);
    let runtime = DeploymentDnsRuntime::from_state(&state, dns::CLOUDFLARE_API);
    let result = apply_saved_deployment_dns_with_runtime(
        &runtime,
        org,
        tenant,
        authed.actor.user.id,
        revision,
        allow_deletes,
    )
    .await?;
    Ok(Json(result))
}

struct ApplyActor {
    org: Uuid,
    tenant: Uuid,
    user: Uuid,
}

async fn apply_saved_deployment_dns_with_runtime(
    runtime: &DeploymentDnsRuntime<'_>,
    org: Uuid,
    tenant: Uuid,
    user: Uuid,
    revision: i64,
    allow_deletes: bool,
) -> ApiResult<DeploymentDnsApplyResult> {
    let plans = compute_saved_deployment_dns_plans(runtime, tenant, revision).await?;
    let actor = ApplyActor { org, tenant, user };
    let client = dns::Client::default();
    let mut providers = std::collections::HashMap::<Uuid, dns::Provider>::new();
    let mut non_deletes = Vec::new();
    let mut deletes = Vec::new();
    for plan in plans {
        for entry in plan.records {
            if entry.action == "delete" {
                deletes.push((plan.dns_provider_id, entry));
            } else {
                non_deletes.push((plan.dns_provider_id, entry));
            }
        }
    }

    let mut entries = Vec::with_capacity(non_deletes.len() + deletes.len());
    for (provider_id, entry) in non_deletes.into_iter().chain(deletes) {
        let applied = apply_plan_entry(
            runtime,
            &actor,
            &client,
            &mut providers,
            provider_id,
            entry,
            allow_deletes,
        )
        .await?;
        entries.push(applied);
    }

    let mut summary = DeploymentDnsApplySummary::default();
    for entry in &entries {
        summary.tally(&entry.status);
    }
    runtime
        .store
        .record_audit(
            AuditEntry::new(
                Some(user),
                "deployment_dns.apply",
                format!("deployment:{tenant}:{revision}"),
            )
            .org(org)
            .tenant(tenant)
            .after(serde_json::json!({
                "revision": revision,
                "allow_deletes": allow_deletes,
                "summary": &summary,
            })),
        )
        .await?;

    Ok(DeploymentDnsApplyResult {
        revision,
        allow_deletes,
        summary,
        entries,
    })
}

async fn apply_plan_entry(
    runtime: &DeploymentDnsRuntime<'_>,
    actor: &ApplyActor,
    client: &dns::Client,
    providers: &mut std::collections::HashMap<Uuid, dns::Provider>,
    provider_id: Uuid,
    entry: DeploymentDnsPlanEntry,
    allow_deletes: bool,
) -> ApiResult<DeploymentDnsApplyEntry> {
    match entry.action.as_str() {
        "unchanged" => Ok(apply_outcome(provider_id, entry, "unchanged", None, None)),
        "unmanaged" => Ok(apply_outcome(
            provider_id,
            entry,
            "skipped",
            None,
            Some("unmanaged"),
        )),
        "pending" => Ok(apply_outcome(
            provider_id,
            entry,
            "skipped",
            None,
            Some("pending"),
        )),
        "conflict" => Ok(apply_outcome(
            provider_id,
            entry,
            "conflict",
            None,
            Some("conflict"),
        )),
        "create" => apply_create_entry(runtime, actor, client, providers, provider_id, entry).await,
        "update" => {
            apply_mutation_entry(runtime, actor, client, providers, provider_id, entry, false).await
        }
        "delete" if !allow_deletes => Ok(apply_outcome(
            provider_id,
            entry,
            "skipped",
            None,
            Some("deletes_not_confirmed"),
        )),
        "delete" => {
            apply_mutation_entry(runtime, actor, client, providers, provider_id, entry, true).await
        }
        _ => Ok(apply_outcome(
            provider_id,
            entry,
            "skipped",
            None,
            Some("unsupported_action"),
        )),
    }
}

fn apply_audit(
    actor: &ApplyActor,
    action: &'static str,
    resource: String,
    after: Option<serde_json::Value>,
) -> AuditEntry {
    let entry = AuditEntry::new(Some(actor.user), action, resource)
        .org(actor.org)
        .tenant(actor.tenant);
    match after {
        Some(value) => entry.after(value),
        None => entry,
    }
}

async fn apply_create_entry(
    runtime: &DeploymentDnsRuntime<'_>,
    actor: &ApplyActor,
    client: &dns::Client,
    providers: &mut std::collections::HashMap<Uuid, dns::Provider>,
    provider_id: Uuid,
    entry: DeploymentDnsPlanEntry,
) -> ApiResult<DeploymentDnsApplyEntry> {
    let provider = cached_provider(runtime, actor.tenant, provider_id, providers).await?;
    let draft = ManagedDnsRecord {
        id: Uuid::now_v7(),
        tenant_id: actor.tenant,
        dns_provider_id: provider_id,
        name: entry.name.clone(),
        kind: entry.kind.clone(),
        content: entry.content.clone(),
        state: "pending".into(),
        remote_zone_id: None,
        remote_record_id: None,
        pending_action: None,
        pending_content: None,
        created_at: clock::now(),
        purpose: None,
    };
    let reserve_audit = apply_audit(
        actor,
        "managed_dns.reserve",
        format!("dns:{}:{}", entry.name, entry.kind),
        Some(
            serde_json::json!({"provider_id": provider_id, "name": entry.name, "kind": entry.kind}),
        ),
    );
    let reserved = match runtime
        .acme
        .reserve_managed_dns_record(&draft, reserve_audit)
        .await
    {
        Ok(record) => record,
        Err(StoreError::Conflict) => {
            return Ok(apply_outcome(
                provider_id,
                entry,
                "conflict",
                None,
                Some("concurrent_change"),
            ));
        }
        Err(err) => return Err(err.into()),
    };
    if reserved.state == "active" {
        let (status, reason) = if reserved.content == entry.content {
            ("unchanged", None)
        } else {
            ("conflict", Some("concurrent_change"))
        };
        return Ok(apply_outcome(
            provider_id,
            entry,
            status,
            Some(reserved.id),
            reason,
        ));
    }
    let Ok((zone_id, remote_id)) = provider
        .ensure_managed_record(
            client,
            &entry.name,
            &entry.kind,
            &entry.content,
            reserved.id,
        )
        .await
    else {
        return Ok(apply_outcome(
            provider_id,
            entry,
            "failed",
            Some(reserved.id),
            Some("provider_unavailable"),
        ));
    };
    let activate_audit = apply_audit(
        actor,
        "managed_dns.activate",
        format!("managed_dns:{}", reserved.id),
        Some(
            serde_json::json!({"provider_id": provider_id, "name": entry.name, "kind": entry.kind, "record_id": remote_id}),
        ),
    );
    runtime
        .acme
        .activate_managed_dns_record(reserved.id, &zone_id, &remote_id, activate_audit)
        .await?;
    Ok(apply_outcome(
        provider_id,
        entry,
        "created",
        Some(reserved.id),
        None,
    ))
}

async fn execute_provider_mutation(
    provider: &dns::Provider,
    client: &dns::Client,
    record: &ManagedDnsRecord,
    desired: Option<&str>,
) -> Result<(), (&'static str, &'static str)> {
    let (Some(zone_id), Some(remote_id)) = (
        record.remote_zone_id.as_deref(),
        record.remote_record_id.as_deref(),
    ) else {
        return Err(("failed", "missing_provider_id"));
    };
    provider
        .mutate_managed_record(
            client,
            &record.name,
            &record.kind,
            &record.content,
            desired,
            record.id,
            zone_id,
            remote_id,
        )
        .await
        .map_err(|err| match err {
            dns::ManagedMutationError::Conflict => ("conflict", "provider_conflict"),
            dns::ManagedMutationError::Unavailable => ("failed", "provider_unavailable"),
        })
}

async fn apply_mutation_entry(
    runtime: &DeploymentDnsRuntime<'_>,
    actor: &ApplyActor,
    client: &dns::Client,
    providers: &mut std::collections::HashMap<Uuid, dns::Provider>,
    provider_id: Uuid,
    entry: DeploymentDnsPlanEntry,
    is_delete: bool,
) -> ApiResult<DeploymentDnsApplyEntry> {
    let Some(managed_id) = entry.managed_record_id else {
        return Ok(apply_outcome(
            provider_id,
            entry,
            "conflict",
            None,
            Some("missing_ownership"),
        ));
    };
    let provider = cached_provider(runtime, actor.tenant, provider_id, providers).await?;
    let (action, desired, begin_action, finish_action, status, after) = if is_delete {
        (
            "delete",
            None,
            "managed_dns.delete_begin",
            "managed_dns.delete",
            "deleted",
            None,
        )
    } else {
        (
            "update",
            Some(entry.content.as_str()),
            "managed_dns.update_begin",
            "managed_dns.update",
            "updated",
            Some(serde_json::json!({"content": entry.content})),
        )
    };
    let begin_audit = apply_audit(
        actor,
        begin_action,
        format!("managed_dns:{managed_id}"),
        after.clone(),
    );
    let record = match runtime
        .acme
        .begin_managed_dns_mutation(actor.tenant, managed_id, action, desired, begin_audit)
        .await
    {
        Ok(record) => record,
        Err(StoreError::Conflict | StoreError::NotFound) => {
            return Ok(apply_outcome(
                provider_id,
                entry,
                "conflict",
                Some(managed_id),
                Some("concurrent_change"),
            ));
        }
        Err(err) => return Err(err.into()),
    };
    if let Err((err_status, reason)) =
        execute_provider_mutation(provider, client, &record, desired).await
    {
        return Ok(apply_outcome(
            provider_id,
            entry,
            err_status,
            Some(managed_id),
            Some(reason),
        ));
    }
    let finish_audit = apply_audit(
        actor,
        finish_action,
        format!("managed_dns:{managed_id}"),
        after,
    );
    if is_delete {
        runtime
            .acme
            .finish_managed_dns_delete(actor.tenant, managed_id, finish_audit)
            .await?;
    } else {
        runtime
            .acme
            .finish_managed_dns_update(actor.tenant, managed_id, &entry.content, finish_audit)
            .await?;
    }
    Ok(apply_outcome(
        provider_id,
        entry,
        status,
        Some(managed_id),
        None,
    ))
}

#[derive(Debug, Default, Clone, Serialize, ToSchema, PartialEq, Eq)]
pub struct ManagedDnsDriftSummary {
    pub in_sync: usize,
    pub pending: usize,
    pub out_of_date: usize,
    pub orphaned: usize,
    pub drifted: usize,
}

impl ManagedDnsDriftSummary {
    fn tally(&mut self, status: dns::ManagedDnsDriftStatus) {
        match status {
            dns::ManagedDnsDriftStatus::InSync => self.in_sync += 1,
            dns::ManagedDnsDriftStatus::Pending => self.pending += 1,
            dns::ManagedDnsDriftStatus::OutOfDate => self.out_of_date += 1,
            dns::ManagedDnsDriftStatus::Orphaned => self.orphaned += 1,
            _ => self.drifted += 1,
        }
    }
}

#[derive(Debug, Clone, Serialize, ToSchema, PartialEq, Eq)]
pub struct ManagedDnsDriftEntry {
    pub managed_record_id: Uuid,
    pub dns_provider_id: Uuid,
    pub name: String,
    pub kind: String,
    pub stored_content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployed_content: Option<String>,
    /// `in_sync`, `pending`, `out_of_date`, `orphaned`, `drifted_value`, `drifted_marker`,
    /// `drifted_zone`, `missing_remote`, or `conflict`.
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_action: Option<String>,
    /// Only record types currently present at this name; external values remain private.
    pub existing_types: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ManagedDnsDriftReport {
    pub latest_revision: Option<i64>,
    pub has_external_drift: bool,
    pub summary: ManagedDnsDriftSummary,
    pub records: Vec<ManagedDnsDriftEntry>,
}

/// Read-only drift check comparing all opngw-owned DNS records against live Cloudflare records
/// and the latest deployed revision. Never mutates DNS or exposes external values.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/managed-dns-records/drift", tag = "acme",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, body = ManagedDnsDriftReport)))]
pub async fn managed_dns_drift(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<ManagedDnsDriftReport>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    if !authed.actor.can(Permission::ConfigWrite, scope) {
        authed.require(Permission::ConfigDeploy, scope)?;
    }
    let runtime = DeploymentDnsRuntime::from_state(&state, dns::CLOUDFLARE_API);
    Ok(Json(compute_managed_dns_drift(&runtime, tenant).await?))
}

#[allow(clippy::too_many_lines)]
async fn compute_managed_dns_drift(
    runtime: &DeploymentDnsRuntime<'_>,
    tenant: Uuid,
) -> ApiResult<ManagedDnsDriftReport> {
    let latest_revision = runtime
        .config
        .deployments(tenant)
        .await?
        .first()
        .map(|dep| dep.revision);
    let declared = match latest_revision {
        Some(rev) => {
            runtime
                .config
                .deployment_dns_declarations(tenant, rev)
                .await?
        }
        None => Vec::new(),
    };
    let declared_map: std::collections::HashMap<(Uuid, String, String), String> = declared
        .into_iter()
        .map(|item| ((item.dns_provider_id, item.name, item.kind), item.content))
        .collect();
    let managed = runtime.acme.managed_dns_records(tenant).await?;
    let client = dns::Client::default();
    let mut providers = std::collections::HashMap::<Uuid, dns::Provider>::new();
    let mut fetched = std::collections::HashMap::<(Uuid, String), Vec<dns::ExternalRecord>>::new();
    let mut zones = std::collections::HashMap::<(Uuid, String), String>::new();
    let mut summary = ManagedDnsDriftSummary::default();
    let mut entries = Vec::with_capacity(managed.len());

    for record in &managed {
        // Records of the records API and verification records (ADR-0115) are their own
        // declaration: never orphaned by a deployment, never deleted by a reconcile.
        let deployed_content = if record.purpose.is_some() {
            Some(record.content.clone())
        } else {
            declared_map
                .get(&(
                    record.dns_provider_id,
                    record.name.clone(),
                    record.kind.clone(),
                ))
                .cloned()
        };
        let (status, existing_types) = if record.state == "pending"
            || record.pending_action.is_some()
        {
            (dns::ManagedDnsDriftStatus::Pending, Vec::new())
        } else {
            let provider =
                cached_provider(runtime, tenant, record.dns_provider_id, &mut providers).await?;
            let key = (record.dns_provider_id, record.name.clone());
            if !fetched.contains_key(&key) {
                let live = provider
                    .records_at(&client, &record.name)
                    .await
                    .map_err(|_| {
                        ApiError::unavailable(
                            "cannot read DNS records; check provider token and zone",
                        )
                    })?;
                fetched.insert(key.clone(), live);
            }
            if !zones.contains_key(&key) {
                let zone = provider
                    .zone_for_name(&client, &record.name)
                    .await
                    .map_err(|_| ApiError::unavailable("cannot resolve the DNS provider zone"))?;
                zones.insert(key.clone(), zone);
            }
            let live = &fetched[&key];
            let types = live
                .iter()
                .map(|item| item.kind.clone())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            let status = dns::classify_managed_drift(
                plan_ownership(record),
                record.remote_zone_id.as_deref(),
                Some(zones[&key].as_str()),
                live,
                deployed_content.as_deref(),
            );
            (status, types)
        };
        summary.tally(status);
        entries.push(ManagedDnsDriftEntry {
            managed_record_id: record.id,
            dns_provider_id: record.dns_provider_id,
            name: record.name.clone(),
            kind: record.kind.clone(),
            stored_content: record.content.clone(),
            deployed_content,
            status: status.as_str().into(),
            pending_action: record.pending_action.clone(),
            existing_types,
        });
    }
    Ok(ManagedDnsDriftReport {
        latest_revision,
        has_external_drift: summary.drifted > 0,
        summary,
        records: entries,
    })
}

const fn default_true() -> bool {
    true
}

/// Request options for reconciling managed DNS records with the latest deployed revision.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ManagedDnsReconcileRequest {
    /// Must be explicitly `true` to delete orphaned opngw-owned records no longer declared by the
    /// latest deployed revision. Defaults to `false`.
    #[serde(default)]
    pub allow_deletes: bool,
    /// When `true` (default), any externally modified, unmarked, zone-mismatched, or missing owned
    /// record aborts reconciliation before any provider mutation occurs.
    #[serde(default = "default_true")]
    pub abort_on_drift: bool,
}

impl Default for ManagedDnsReconcileRequest {
    fn default() -> Self {
        Self {
            allow_deletes: false,
            abort_on_drift: true,
        }
    }
}

#[derive(Debug, Default, Clone, Serialize, ToSchema, PartialEq, Eq)]
pub struct ManagedDnsReconcileSummary {
    pub recovered: usize,
    pub created: usize,
    pub updated: usize,
    pub deleted: usize,
    pub unchanged: usize,
    pub skipped: usize,
    pub conflicts: usize,
    pub failed: usize,
}

impl ManagedDnsReconcileSummary {
    fn tally(&mut self, status: &str) {
        match status {
            "recovered" => self.recovered += 1,
            "created" => self.created += 1,
            "updated" => self.updated += 1,
            "deleted" => self.deleted += 1,
            "unchanged" => self.unchanged += 1,
            "conflict" => self.conflicts += 1,
            "failed" => self.failed += 1,
            _ => self.skipped += 1,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ManagedDnsReconcileResult {
    pub latest_revision: Option<i64>,
    pub allow_deletes: bool,
    pub abort_on_drift: bool,
    pub aborted_due_to_drift: bool,
    pub drift_summary: ManagedDnsDriftSummary,
    pub summary: ManagedDnsReconcileSummary,
    pub entries: Vec<DeploymentDnsApplyEntry>,
}

/// Explicitly reconciles opngw-owned DNS records with the latest deployed revision. Detects
/// externally modified records before any provider mutation and records an audit summary.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/managed-dns-records/reconcile", tag = "acme",
    request_body = ManagedDnsReconcileRequest,
    params(("tenant" = Uuid, Path)),
    responses((status = 200, body = ManagedDnsReconcileResult)))]
pub async fn reconcile_managed_dns(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    input: Option<Json<ManagedDnsReconcileRequest>>,
) -> ApiResult<Json<ManagedDnsReconcileResult>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let opts = input.map_or_else(ManagedDnsReconcileRequest::default, |Json(body)| body);
    let runtime = DeploymentDnsRuntime::from_state(&state, dns::CLOUDFLARE_API);
    let result = reconcile_managed_dns_with_runtime(
        &runtime,
        org,
        tenant,
        authed.actor.user.id,
        opts.allow_deletes,
        opts.abort_on_drift,
    )
    .await?;
    Ok(Json(result))
}

#[allow(clippy::too_many_lines)]
async fn reconcile_managed_dns_with_runtime(
    runtime: &DeploymentDnsRuntime<'_>,
    org: Uuid,
    tenant: Uuid,
    user: Uuid,
    allow_deletes: bool,
    abort_on_drift: bool,
) -> ApiResult<ManagedDnsReconcileResult> {
    let drift = compute_managed_dns_drift(runtime, tenant).await?;
    let actor = ApplyActor { org, tenant, user };
    if abort_on_drift && drift.has_external_drift {
        let entries: Vec<DeploymentDnsApplyEntry> = drift
            .records
            .iter()
            .filter(|rec| {
                !matches!(
                    rec.status.as_str(),
                    "in_sync" | "pending" | "out_of_date" | "orphaned"
                )
            })
            .map(|rec| DeploymentDnsApplyEntry {
                dns_provider_id: rec.dns_provider_id,
                name: rec.name.clone(),
                kind: rec.kind.clone(),
                content: rec.stored_content.clone(),
                planned_action: "conflict".into(),
                status: "conflict".into(),
                managed_record_id: Some(rec.managed_record_id),
                reason: Some(rec.status.clone()),
            })
            .collect();
        let mut summary = ManagedDnsReconcileSummary::default();
        for entry in &entries {
            summary.tally(&entry.status);
        }
        record_reconcile_audit(
            runtime,
            &actor,
            drift.latest_revision,
            allow_deletes,
            abort_on_drift,
            true,
            &drift.summary,
            &summary,
        )
        .await?;
        return Ok(ManagedDnsReconcileResult {
            latest_revision: drift.latest_revision,
            allow_deletes,
            abort_on_drift,
            aborted_due_to_drift: true,
            drift_summary: drift.summary,
            summary,
            entries,
        });
    }

    let client = dns::Client::default();
    let mut providers = std::collections::HashMap::<Uuid, dns::Provider>::new();
    let mut entries = Vec::new();
    recover_pending_managed_dns(runtime, &actor, &client, &mut providers, &mut entries).await?;

    let mut target_keys = std::collections::HashSet::new();
    if let Some(revision) = drift.latest_revision {
        let saved = runtime
            .config
            .deployment_dns_declarations(tenant, revision)
            .await?;
        let mut grouped = std::collections::BTreeMap::<Uuid, Vec<DnsRecordPreviewRequest>>::new();
        for decl in saved {
            target_keys.insert((decl.dns_provider_id, decl.name.clone(), decl.kind.clone()));
            grouped
                .entry(decl.dns_provider_id)
                .or_default()
                .push(DnsRecordPreviewRequest {
                    name: decl.name,
                    kind: decl.kind,
                    content: decl.content,
                });
        }
        for (provider_id, records) in grouped {
            let plan = build_deployment_dns_plan(
                runtime,
                tenant,
                revision,
                DeploymentDnsPlanRequest {
                    dns_provider_id: provider_id,
                    records,
                },
            )
            .await?;
            for entry in plan.records {
                let applied = apply_plan_entry(
                    runtime,
                    &actor,
                    &client,
                    &mut providers,
                    provider_id,
                    entry,
                    allow_deletes,
                )
                .await?;
                entries.push(applied);
            }
        }
    }

    reconcile_orphaned_managed_dns(
        runtime,
        &actor,
        &client,
        &mut providers,
        &target_keys,
        allow_deletes,
        &mut entries,
    )
    .await?;

    let mut summary = ManagedDnsReconcileSummary::default();
    for entry in &entries {
        summary.tally(&entry.status);
    }
    record_reconcile_audit(
        runtime,
        &actor,
        drift.latest_revision,
        allow_deletes,
        abort_on_drift,
        false,
        &drift.summary,
        &summary,
    )
    .await?;
    Ok(ManagedDnsReconcileResult {
        latest_revision: drift.latest_revision,
        allow_deletes,
        abort_on_drift,
        aborted_due_to_drift: false,
        drift_summary: drift.summary,
        summary,
        entries,
    })
}

async fn recover_pending_managed_dns(
    runtime: &DeploymentDnsRuntime<'_>,
    actor: &ApplyActor,
    client: &dns::Client,
    providers: &mut std::collections::HashMap<Uuid, dns::Provider>,
    out: &mut Vec<DeploymentDnsApplyEntry>,
) -> ApiResult<()> {
    let managed = runtime.acme.managed_dns_records(actor.tenant).await?;
    for record in managed {
        if record.state == "pending" {
            let provider =
                cached_provider(runtime, actor.tenant, record.dns_provider_id, providers).await?;
            let (status, reason) = match provider
                .ensure_managed_record(
                    client,
                    &record.name,
                    &record.kind,
                    &record.content,
                    record.id,
                )
                .await
            {
                Ok((zone_id, remote_id)) => {
                    let audit = apply_audit(
                        actor,
                        "managed_dns.activate",
                        format!("managed_dns:{}", record.id),
                        Some(
                            serde_json::json!({"provider_id": record.dns_provider_id, "name": record.name, "kind": record.kind, "record_id": remote_id}),
                        ),
                    );
                    runtime
                        .acme
                        .activate_managed_dns_record(record.id, &zone_id, &remote_id, audit)
                        .await?;
                    ("recovered", None)
                }
                Err(_) => ("failed", Some("provider_unavailable")),
            };
            out.push(DeploymentDnsApplyEntry {
                dns_provider_id: record.dns_provider_id,
                name: record.name,
                kind: record.kind,
                content: record.content,
                planned_action: "pending".into(),
                status: status.into(),
                managed_record_id: Some(record.id),
                reason: reason.map(str::to_owned),
            });
            continue;
        }
        let Some(pending_action) = record.pending_action.as_deref() else {
            continue;
        };
        let provider =
            cached_provider(runtime, actor.tenant, record.dns_provider_id, providers).await?;
        let desired = if pending_action == "update" {
            record.pending_content.as_deref()
        } else {
            None
        };
        let (status, reason) =
            match execute_provider_mutation(provider, client, &record, desired).await {
                Ok(()) if pending_action == "delete" => {
                    let audit = apply_audit(
                        actor,
                        "managed_dns.delete",
                        format!("managed_dns:{}", record.id),
                        None,
                    );
                    runtime
                        .acme
                        .finish_managed_dns_delete(actor.tenant, record.id, audit)
                        .await?;
                    ("recovered", None)
                }
                Ok(()) => {
                    let next_content = desired.unwrap_or(&record.content);
                    let audit = apply_audit(
                        actor,
                        "managed_dns.update",
                        format!("managed_dns:{}", record.id),
                        Some(serde_json::json!({"content": next_content})),
                    );
                    runtime
                        .acme
                        .finish_managed_dns_update(actor.tenant, record.id, next_content, audit)
                        .await?;
                    ("recovered", None)
                }
                Err((err_status, reason)) => (err_status, Some(reason)),
            };
        out.push(DeploymentDnsApplyEntry {
            dns_provider_id: record.dns_provider_id,
            name: record.name,
            kind: record.kind,
            content: record.pending_content.unwrap_or(record.content),
            planned_action: "pending".into(),
            status: status.into(),
            managed_record_id: Some(record.id),
            reason: reason.map(str::to_owned),
        });
    }
    Ok(())
}

async fn reconcile_orphaned_managed_dns(
    runtime: &DeploymentDnsRuntime<'_>,
    actor: &ApplyActor,
    client: &dns::Client,
    providers: &mut std::collections::HashMap<Uuid, dns::Provider>,
    target_keys: &std::collections::HashSet<(Uuid, String, String)>,
    allow_deletes: bool,
    out: &mut Vec<DeploymentDnsApplyEntry>,
) -> ApiResult<()> {
    let managed = runtime.acme.managed_dns_records(actor.tenant).await?;
    for record in managed {
        if record.state != "active" || record.pending_action.is_some() {
            continue;
        }
        // Records with a purpose (records API, verification, application environments) are
        // their own declaration and never orphans of the tenant configuration (ADR-0115,
        // ADR-0168 §3).
        if record.purpose.is_some() {
            continue;
        }
        if target_keys.contains(&(
            record.dns_provider_id,
            record.name.clone(),
            record.kind.clone(),
        )) {
            continue;
        }
        let provider =
            cached_provider(runtime, actor.tenant, record.dns_provider_id, providers).await?;
        let live = provider
            .records_at(client, &record.name)
            .await
            .map_err(|_| {
                ApiError::unavailable("cannot read DNS records; check provider token and zone")
            })?;
        let zone = provider
            .zone_for_name(client, &record.name)
            .await
            .map_err(|_| ApiError::unavailable("cannot resolve the DNS provider zone"))?;
        let mut action = dns::deployment_dns_removal_action(
            &record.kind,
            &record.content,
            &live,
            Some(plan_ownership(&record)),
        );
        if action == dns::DeploymentDnsAction::Delete
            && record.remote_zone_id.as_deref() != Some(zone.as_str())
        {
            action = dns::DeploymentDnsAction::Conflict;
        }
        let plan_entry = DeploymentDnsPlanEntry {
            name: record.name,
            kind: record.kind,
            content: record.content,
            action: action.as_str().into(),
            managed_record_id: Some(record.id),
            existing_types: Vec::new(),
        };
        let applied = apply_plan_entry(
            runtime,
            actor,
            client,
            providers,
            record.dns_provider_id,
            plan_entry,
            allow_deletes,
        )
        .await?;
        out.push(applied);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn record_reconcile_audit(
    runtime: &DeploymentDnsRuntime<'_>,
    actor: &ApplyActor,
    latest_revision: Option<i64>,
    allow_deletes: bool,
    abort_on_drift: bool,
    aborted_due_to_drift: bool,
    drift_summary: &ManagedDnsDriftSummary,
    summary: &ManagedDnsReconcileSummary,
) -> ApiResult<()> {
    runtime
        .store
        .record_audit(apply_audit(
            actor,
            "managed_dns.reconcile",
            format!("tenant:{}:dns", actor.tenant),
            Some(serde_json::json!({
                "latest_revision": latest_revision,
                "allow_deletes": allow_deletes,
                "abort_on_drift": abort_on_drift,
                "aborted_due_to_drift": aborted_due_to_drift,
                "drift_summary": drift_summary,
                "summary": summary,
            })),
        ))
        .await?;
    Ok(())
}

fn apply_outcome(
    dns_provider_id: Uuid,
    entry: DeploymentDnsPlanEntry,
    status: &str,
    managed_record_id: Option<Uuid>,
    reason: Option<&str>,
) -> DeploymentDnsApplyEntry {
    DeploymentDnsApplyEntry {
        dns_provider_id,
        name: entry.name,
        kind: entry.kind,
        content: entry.content,
        planned_action: entry.action,
        status: status.into(),
        managed_record_id: managed_record_id.or(entry.managed_record_id),
        reason: reason.map(str::to_owned),
    }
}

async fn cached_provider<'a>(
    runtime: &DeploymentDnsRuntime<'_>,
    tenant: Uuid,
    provider_id: Uuid,
    providers: &'a mut std::collections::HashMap<Uuid, dns::Provider>,
) -> ApiResult<&'a dns::Provider> {
    use std::collections::hash_map::Entry;
    match providers.entry(provider_id) {
        Entry::Occupied(entry) => Ok(entry.into_mut()),
        Entry::Vacant(entry) => {
            let provider = record_provider_with_runtime(runtime, tenant, provider_id).await?;
            Ok(entry.insert(provider))
        }
    }
}

pub(super) fn plan_ownership(record: &ManagedDnsRecord) -> dns::PlanOwnership<'_> {
    dns::PlanOwnership {
        id: record.id,
        kind: &record.kind,
        content: &record.content,
        state: &record.state,
        pending_action: record.pending_action.as_deref(),
        remote_record_id: record.remote_record_id.as_deref(),
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ManagedDnsRecordView {
    pub id: Uuid,
    pub dns_provider_id: Uuid,
    pub name: String,
    pub kind: String,
    pub content: String,
    /// `pending` or `active`; pending can be retried after a remote timeout or restart.
    pub state: String,
    pub pending_action: Option<String>,
    pub created_at: String,
    /// Why opngw owns the record (ADR-0115): absent for route records and deployment
    /// declarations, `record` for the records API, `verification:<claim>` for a domain
    /// verification record opngw published itself.
    pub purpose: Option<String>,
}

impl From<ManagedDnsRecord> for ManagedDnsRecordView {
    fn from(record: ManagedDnsRecord) -> Self {
        Self {
            id: record.id,
            dns_provider_id: record.dns_provider_id,
            name: record.name,
            kind: record.kind,
            content: record.content,
            state: record.state,
            pending_action: record.pending_action,
            created_at: clock::format(record.created_at),
            purpose: record.purpose,
        }
    }
}

/// Lists only records created or reserved by opngw, not arbitrary provider-zone contents.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/managed-dns-records", tag = "acme",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = Vec<ManagedDnsRecordView>)))]
pub async fn managed_dns_records(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Vec<ManagedDnsRecordView>>> {
    tenant_scope(&state, &authed, tenant).await?;
    let rows = state.acme.managed_dns_records(tenant).await?;
    Ok(Json(rows.into_iter().map(Into::into).collect()))
}

/// Creates a record of any managed type (ADR-0115) at a name the tenant owns. A pending intent is
/// persisted before the provider call, and a marker in the provider record makes retries safe.
/// Record-set types (TXT, MX, SRV, CAA, NS) may join other values at the name; a value that
/// exists unowned, a CNAME at the name or a second TXT policy record (`v=spf1`, …) is `409`.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/dns-providers/{id}/records", tag = "acme",
    request_body = DnsRecordPreviewRequest,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 201, body = ManagedDnsRecordView),
              (status = 200, body = ManagedDnsRecordView, description = "already managed"),
              (status = 403, body = super::ErrorBody, description = "dns_name_not_owned"),
              (status = 409, body = super::ErrorBody),
              (status = 422, body = super::ErrorBody, description = "dns_zone_not_found")))]
pub async fn create_managed_dns_record(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<DnsRecordPreviewRequest>,
) -> ApiResult<(StatusCode, Json<ManagedDnsRecordView>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let checked = super::dns_records::check_record(&state, tenant, org, &input).await?;
    let provider = record_provider(&state, tenant, id).await?;
    let (status, view) = super::dns_records::create_record(
        &state,
        tenant,
        org,
        Some(authed.actor.user.id),
        id,
        &provider,
        &checked,
    )
    .await?;
    Ok((status, Json(view)))
}

fn managed_dns_error(error: dns::ManagedMutationError) -> ApiError {
    match error {
        dns::ManagedMutationError::Conflict => ApiError::new(
            StatusCode::CONFLICT,
            "conflict",
            "the provider record no longer matches opngw ownership or value",
        ),
        dns::ManagedMutationError::Unavailable => ApiError::unavailable(
            "the DNS provider request failed; retry the same operation safely",
        ),
    }
}

/// Changes only a record previously created by opngw. The name and kind are immutable.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/managed-dns-records/{id}", tag = "acme",
    request_body = DnsRecordPreviewRequest,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = ManagedDnsRecordView)))]
pub async fn update_managed_dns_record(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<DnsRecordPreviewRequest>,
) -> ApiResult<Json<ManagedDnsRecordView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let checked = super::dns_records::check_record(&state, tenant, org, &input).await?;
    let (name, content) = (checked.name.clone(), checked.value.canonical());
    let record = state
        .acme
        .managed_dns_records(tenant)
        .await?
        .into_iter()
        .find(|record| record.id == id)
        .ok_or_else(ApiError::not_found)?;
    if record.name != name || record.kind != checked.value.kind() {
        return Err(ApiError::bad_request(
            "managed DNS name and kind cannot be changed",
        ));
    }
    if record.content == content && record.pending_action.is_none() {
        return Ok(Json(record.into()));
    }
    let provider = record_provider(&state, tenant, record.dns_provider_id).await?;
    let record = state
        .acme
        .begin_managed_dns_mutation(
            tenant,
            id,
            "update",
            Some(&content),
            AuditEntry::new(
                Some(authed.actor.user.id),
                "managed_dns.update_begin",
                format!("managed_dns:{id}"),
            )
            .org(org)
            .tenant(tenant)
            .after(serde_json::json!({"content": content})),
        )
        .await?;
    provider
        .mutate_managed_record(
            &dns::Client::default(),
            &record.name,
            &record.kind,
            &record.content,
            Some(&content),
            record.id,
            record
                .remote_zone_id
                .as_deref()
                .ok_or_else(|| ApiError::unavailable("missing provider zone ID"))?,
            record
                .remote_record_id
                .as_deref()
                .ok_or_else(|| ApiError::unavailable("missing provider record ID"))?,
        )
        .await
        .map_err(managed_dns_error)?;
    state
        .acme
        .finish_managed_dns_update(
            tenant,
            id,
            &content,
            AuditEntry::new(
                Some(authed.actor.user.id),
                "managed_dns.update",
                format!("managed_dns:{id}"),
            )
            .org(org)
            .tenant(tenant)
            .after(serde_json::json!({"content": content})),
        )
        .await?;
    Ok(Json(ManagedDnsRecordView {
        content,
        pending_action: None,
        ..record.into()
    }))
}

/// Deletes only the provider record whose ID, marker and old value match the stored ownership.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/managed-dns-records/{id}", tag = "acme",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 204)))]
pub async fn delete_managed_dns_record(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    remove_managed_dns_record(&state, Some(authed.actor.user.id), org, tenant, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Deletes a provider-managed DNS record at its provider, then its ownership row (also the
/// organization deletion's cascade, ADR-0164).
pub(super) async fn remove_managed_dns_record(
    state: &super::AppState,
    actor: Option<Uuid>,
    org: Uuid,
    tenant: Uuid,
    id: Uuid,
) -> ApiResult<()> {
    let record = state
        .acme
        .managed_dns_records(tenant)
        .await?
        .into_iter()
        .find(|record| record.id == id)
        .ok_or_else(ApiError::not_found)?;
    let provider = record_provider(state, tenant, record.dns_provider_id).await?;
    let record = state
        .acme
        .begin_managed_dns_mutation(
            tenant,
            id,
            "delete",
            None,
            AuditEntry::new(
                actor,
                "managed_dns.delete_begin",
                format!("managed_dns:{id}"),
            )
            .org(org)
            .tenant(tenant),
        )
        .await?;
    provider
        .mutate_managed_record(
            &dns::Client::default(),
            &record.name,
            &record.kind,
            &record.content,
            None,
            record.id,
            record
                .remote_zone_id
                .as_deref()
                .ok_or_else(|| ApiError::unavailable("missing provider zone ID"))?,
            record
                .remote_record_id
                .as_deref()
                .ok_or_else(|| ApiError::unavailable("missing provider record ID"))?,
        )
        .await
        .map_err(managed_dns_error)?;
    state
        .acme
        .finish_managed_dns_delete(
            tenant,
            id,
            AuditEntry::new(actor, "managed_dns.delete", format!("managed_dns:{id}"))
                .org(org)
                .tenant(tenant),
        )
        .await?;
    Ok(())
}

/// DNS providers of a tenant (DNS-01).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/dns-providers", tag = "acme",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = Vec<DnsProvider>)))]
pub async fn list_dns_providers(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Vec<DnsProvider>>> {
    tenant_scope(&state, &authed, tenant).await?;
    let providers = state.acme.dns_providers(tenant).await?;
    Ok(Json(
        providers
            .into_iter()
            .map(DnsProvider::try_from)
            .collect::<ApiResult<_>>()?,
    ))
}

/// Adds a DNS provider; its credentials are sealed and never returned.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/dns-providers", tag = "acme",
    request_body = DnsProviderRequest, params(("tenant" = Uuid, Path)),
    responses((status = 201, body = DnsProvider)))]
pub async fn create_dns_provider(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<DnsProviderRequest>,
) -> ApiResult<Response> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let name = input.name.trim().to_owned();
    if name.is_empty() || name.len() > 64 {
        return Err(ApiError::bad_request("name must have 1 to 64 characters"));
    }
    let settings = dns::Settings {
        url: input
            .url
            .map(|u| u.trim().to_owned())
            .filter(|u| !u.is_empty()),
        propagation_seconds: input
            .propagation_seconds
            .unwrap_or(dns::DEFAULT_PROPAGATION),
    };
    dns::validate(
        &input.kind,
        &settings,
        &state.dns_webhooks,
        &state.dns_technitium,
    )
    .map_err(ApiError::bad_request)?;
    if dns::manages_records(&input.kind) && input.secret.trim().is_empty() {
        return Err(ApiError::bad_request("an API token is required"));
    }
    if input.secret.len() > 4096 {
        return Err(ApiError::bad_request("the secret is too long"));
    }
    let vault = state.vault.as_ref().ok_or_else(|| {
        ApiError::bad_request("no [pki] section in control.toml: the PKI is disabled")
    })?;
    let id = Uuid::now_v7();
    let record = DnsProviderRecord {
        id,
        tenant_id: tenant,
        name,
        kind: input.kind,
        settings: serde_json::to_value(&settings)
            .map_err(|_| ApiError::bad_request("invalid settings"))?,
        sealed_secret: vault.seal(
            &format!("dns-provider:{id}"),
            input.secret.trim().as_bytes(),
        )?,
        created_at: clock::now(),
    };
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "dns_provider.create",
        format!("dns_provider:{id}"),
    )
    .org(org)
    .tenant(tenant)
    .after(serde_json::json!({ "name": record.name, "kind": record.kind, "url": settings.url }));
    state.acme.create_dns_provider(&record, entry).await?;
    Ok((StatusCode::CREATED, Json(DnsProvider::try_from(record)?)).into_response())
}

/// Deletes a DNS provider; rejected while a certificate uses it.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/dns-providers/{id}", tag = "acme",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)), responses((status = 204)))]
pub async fn delete_dns_provider(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "dns_provider.delete",
        format!("dns_provider:{id}"),
    )
    .org(org)
    .tenant(tenant);
    state.acme.delete_dns_provider(tenant, id, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::extract::{Path as AxumPath, Query, State as AxumState};
    use axum::routing::get;
    use axum::{Json as AxumJson, Router};
    use opngw_core::auth::RouteAccess;
    use opngw_core::config::RouteConfig;
    use opngw_pki::vault::Vault;
    use serde_json::{Value, json};
    use tokio::sync::Mutex;
    use uuid::Uuid;

    use super::{
        DeploymentDnsApplySummary, DeploymentDnsRuntime, ManagedDnsDriftSummary,
        ManagedDnsReconcileSummary, apply_saved_deployment_dns_with_runtime,
        compute_managed_dns_drift, covered, reconcile_managed_dns_with_runtime,
    };
    use crate::audit::AuditEntry;
    use crate::clock;
    use crate::domain::{Organization, Tenant, User};
    use crate::gateway::{DnsDeclaration, Draft, SignedSnapshot, TenantRouting};
    use crate::store::{
        AcmeStore, AuditFilter, AuditScope, Bootstrap, ConfigStore, DnsProviderRecord,
        ManagedDnsRecord, SnapshotBuilder, SqliteStore, Store, StoredPasskey,
    };

    #[test]
    fn wildcards_need_a_route_directly_below() {
        let routes = ["api.example.com", "*.apps.example.com"];
        assert!(covered("api.example.com", &routes));
        assert!(covered("*.example.com", &routes));
        assert!(covered("*.apps.example.com", &routes));
        assert!(!covered("*.api.example.com", &routes));
        assert!(!covered("*.com", &routes));
        assert!(!covered("www.example.com", &routes));
    }

    #[derive(Clone)]
    struct MockCfRecord {
        id: String,
        name: String,
        kind: String,
        content: String,
        comment: Option<String>,
    }

    #[derive(Clone, Default)]
    struct MockCfState {
        records: Arc<Mutex<Vec<MockCfRecord>>>,
        writes: Arc<AtomicUsize>,
        deletes: Arc<AtomicUsize>,
        next_id: Arc<AtomicUsize>,
    }

    impl MockCfState {
        async fn seed(&self, id: &str, name: &str, kind: &str, content: &str) {
            self.records.lock().await.push(MockCfRecord {
                id: id.into(),
                name: name.into(),
                kind: kind.into(),
                content: content.into(),
                comment: None,
            });
        }
    }

    async fn mock_cf_zones(Query(q): Query<HashMap<String, String>>) -> AxumJson<Value> {
        let result = if q.get("name").map(String::as_str) == Some("example.com") {
            json!([{ "id": "zone-1", "name": "example.com" }])
        } else {
            json!([])
        };
        AxumJson(json!({ "success": true, "result": result }))
    }

    async fn mock_cf_list(
        AxumState(cf): AxumState<MockCfState>,
        Query(q): Query<HashMap<String, String>>,
    ) -> AxumJson<Value> {
        let name = q
            .get("name.exact")
            .or_else(|| q.get("name"))
            .cloned()
            .unwrap_or_default();
        let records = cf.records.lock().await;
        let items: Vec<Value> = records
            .iter()
            .filter(|r| r.name == name)
            .map(|r| {
                json!({
                    "id": r.id,
                    "name": r.name,
                    "type": r.kind,
                    "content": r.content,
                    "comment": r.comment,
                })
            })
            .collect();
        AxumJson(json!({ "success": true, "result": items }))
    }

    async fn mock_cf_create(
        AxumState(cf): AxumState<MockCfState>,
        AxumJson(body): AxumJson<Value>,
    ) -> AxumJson<Value> {
        cf.writes.fetch_add(1, Ordering::SeqCst);
        let id = format!("rec-{}", cf.next_id.fetch_add(1, Ordering::SeqCst) + 1);
        cf.records.lock().await.push(MockCfRecord {
            id: id.clone(),
            name: body["name"].as_str().unwrap_or_default().into(),
            kind: body["type"].as_str().unwrap_or_default().into(),
            content: body["content"].as_str().unwrap_or_default().into(),
            comment: body["comment"].as_str().map(str::to_owned),
        });
        AxumJson(json!({ "success": true, "result": { "id": id } }))
    }

    async fn mock_cf_patch(
        AxumState(cf): AxumState<MockCfState>,
        AxumPath((_, rec_id)): AxumPath<(String, String)>,
        AxumJson(body): AxumJson<Value>,
    ) -> AxumJson<Value> {
        cf.writes.fetch_add(1, Ordering::SeqCst);
        let mut records = cf.records.lock().await;
        let Some(rec) = records.iter_mut().find(|r| r.id == rec_id) else {
            return AxumJson(json!({ "success": false }));
        };
        rec.content = body["content"].as_str().unwrap_or_default().into();
        rec.comment = body["comment"].as_str().map(str::to_owned);
        AxumJson(json!({ "success": true, "result": { "id": rec_id } }))
    }

    async fn mock_cf_delete(
        AxumState(cf): AxumState<MockCfState>,
        AxumPath((_, rec_id)): AxumPath<(String, String)>,
    ) -> AxumJson<Value> {
        cf.writes.fetch_add(1, Ordering::SeqCst);
        cf.deletes.fetch_add(1, Ordering::SeqCst);
        let mut records = cf.records.lock().await;
        let before = records.len();
        records.retain(|r| r.id != rec_id);
        let ok = records.len() < before;
        AxumJson(json!({ "success": ok, "result": { "id": rec_id } }))
    }

    async fn start_mock_cf(cf: MockCfState) -> String {
        let app = Router::new()
            .route("/zones", get(mock_cf_zones))
            .route(
                "/zones/{zone}/dns_records",
                get(mock_cf_list).post(mock_cf_create),
            )
            .route(
                "/zones/{zone}/dns_records/{id}",
                axum::routing::patch(mock_cf_patch).delete(mock_cf_delete),
            )
            .with_state(cf);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    async fn setup_store_and_provider() -> (SqliteStore, Vault, Uuid, Uuid, Uuid, Uuid) {
        let store = SqliteStore::open_for_tests().await.unwrap();
        let vault = Vault::from_key(&[7u8; 32]).unwrap();
        let now = clock::now();
        let user = User {
            id: Uuid::now_v7(),
            email: "op@example.com".into(),
            display_name: "Operator".into(),
            super_admin: false,
            platform_admin: false,
            sso_idp_id: None,
            created_at: now,
        };
        let org = Organization {
            id: Uuid::now_v7(),
            name: "Acme".into(),
            slug: "acme".into(),
            created_at: now,
        };
        let tenant = Tenant {
            id: Uuid::now_v7(),
            organization_id: org.id,
            name: "Prod".into(),
            slug: "prod".into(),
            region: None,
            created_at: now,
        };
        let org_id = org.id;
        let tenant_id = tenant.id;
        let user_id = user.id;
        store
            .bootstrap(&Bootstrap {
                passkey: StoredPasskey {
                    id: Uuid::now_v7(),
                    user_id,
                    name: "test".into(),
                    credential_id: "cred-test".into(),
                    credential: "{}".into(),
                    created_at: now,
                    last_used_at: None,
                },
                user,
                organization: org,
                tenant,
            })
            .await
            .unwrap();
        let provider_id = Uuid::now_v7();
        store
            .create_dns_provider(
                &DnsProviderRecord {
                    id: provider_id,
                    tenant_id,
                    name: "cf-primary".into(),
                    kind: "cloudflare".into(),
                    settings: json!({ "propagation_seconds": 30 }),
                    sealed_secret: vault
                        .seal(&format!("dns-provider:{provider_id}"), b"cf-secret-token")
                        .unwrap(),
                    created_at: now,
                },
                AuditEntry::new(Some(user_id), "dns_provider.create", "test"),
            )
            .await
            .unwrap();
        (store, vault, org_id, tenant_id, user_id, provider_id)
    }

    async fn deploy_with_dns(
        store: &SqliteStore,
        tenant: Uuid,
        user: Uuid,
        provider: Uuid,
        records: &[(&str, &str, &str)],
    ) -> i64 {
        let declarations: Vec<DnsDeclaration> = records
            .iter()
            .map(|(name, kind, content)| DnsDeclaration {
                dns_provider_id: provider,
                name: (*name).into(),
                kind: (*kind).into(),
                content: (*content).into(),
            })
            .collect();
        store
            .save_dns_declarations(
                tenant,
                &declarations,
                AuditEntry::new(Some(user), "dns_declarations.save", "test"),
            )
            .await
            .unwrap();
        let routing = TenantRouting {
            routes: ["app.example.com", "old.example.com", "taken.example.com"]
                .into_iter()
                .map(|host| RouteConfig {
                    host: Some(host.into()),
                    prefix: "/".into(),
                    pool: "web".into(),
                    strip_prefix: false,
                    access: RouteAccess {
                        public: true,
                        ..Default::default()
                    },
                    tenant: Some(tenant.to_string()),
                    api: None,
                    rate_limits: Vec::new(),
                    quotas: Vec::new(),
                    max_body_bytes: None,
                    schema: None,
                    crs: None,
                    version: None,
                    timeout_ms: None,
                    retries: None,
                    rewrite: None,
                    cors: None,
                    websockets: false,
                    region: None,
                    waiting_room: None,
                    cache: None,
                    wasm_plugins: Vec::new(),
                    bucket: None,
                    bucket_cors: Vec::new(),
                })
                .collect(),
            ..Default::default()
        };
        let build: Box<SnapshotBuilder> = Box::new(|version, _| {
            Ok(SignedSnapshot {
                version,
                bytes: b"{}".to_vec(),
                sha256: vec![0u8; 32],
                signature: vec![0u8; 64],
            })
        });
        let draft = Draft {
            dns: declarations,
            ..Default::default()
        };
        let (dep, _) = store
            .deploy(
                tenant,
                user,
                &routing,
                Some(&draft),
                build.as_ref(),
                AuditEntry::new(Some(user), "config.deploy", "test"),
            )
            .await
            .unwrap();
        dep.revision
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn deployment_dns_apply_executes_conflict_free_changes_and_guards_deletes() {
        let (store, vault, org, tenant, user, provider) = setup_store_and_provider().await;
        let cf = MockCfState::default();
        cf.seed("ext-taken", "taken.example.com", "A", "198.51.100.7")
            .await;
        cf.seed("ext-mx", "app.example.com", "MX", "10 mail.example.com")
            .await;
        let api_base = start_mock_cf(cf.clone()).await;
        let runtime = DeploymentDnsRuntime {
            store: &store,
            config: &store,
            acme: &store,
            vault: Some(&vault),
            api_base: &api_base,
            technitium_urls: &[],
        };

        // Rev 1: two conflict-free creates + one unowned conflict; MX coexists untouched.
        let rev1 = deploy_with_dns(
            &store,
            tenant,
            user,
            provider,
            &[
                ("app.example.com", "A", "192.0.2.10"),
                ("old.example.com", "A", "192.0.2.20"),
                ("taken.example.com", "A", "192.0.2.30"),
            ],
        )
        .await;
        let r1 = apply_saved_deployment_dns_with_runtime(&runtime, org, tenant, user, rev1, false)
            .await
            .unwrap();
        assert_eq!(
            r1.summary,
            DeploymentDnsApplySummary {
                created: 2,
                conflicts: 1,
                ..Default::default()
            }
        );
        assert_eq!(cf.writes.load(Ordering::SeqCst), 2);

        // Re-applying Rev 1 is idempotent with zero provider writes.
        let r1_again =
            apply_saved_deployment_dns_with_runtime(&runtime, org, tenant, user, rev1, false)
                .await
                .unwrap();
        assert_eq!(
            r1_again.summary,
            DeploymentDnsApplySummary {
                unchanged: 2,
                conflicts: 1,
                ..Default::default()
            }
        );
        assert_eq!(cf.writes.load(Ordering::SeqCst), 2);

        // Rev 2: updates `app.example.com` and drops `old.example.com`.
        // With `allow_deletes = false`, update runs and delete is skipped.
        let rev2 = deploy_with_dns(
            &store,
            tenant,
            user,
            provider,
            &[
                ("app.example.com", "A", "192.0.2.11"),
                ("taken.example.com", "A", "192.0.2.30"),
            ],
        )
        .await;
        let r2_no_del =
            apply_saved_deployment_dns_with_runtime(&runtime, org, tenant, user, rev2, false)
                .await
                .unwrap();
        assert_eq!(
            r2_no_del.summary,
            DeploymentDnsApplySummary {
                updated: 1,
                skipped: 1,
                conflicts: 1,
                ..Default::default()
            }
        );
        assert_eq!(cf.deletes.load(Ordering::SeqCst), 0);
        let skipped = r2_no_del
            .entries
            .iter()
            .find(|e| e.name == "old.example.com")
            .unwrap();
        assert_eq!(skipped.reason.as_deref(), Some("deletes_not_confirmed"));

        // With `allow_deletes = true`, only the opngw-owned `old.example.com` record is deleted.
        let r2_del =
            apply_saved_deployment_dns_with_runtime(&runtime, org, tenant, user, rev2, true)
                .await
                .unwrap();
        assert_eq!(
            r2_del.summary,
            DeploymentDnsApplySummary {
                deleted: 1,
                unchanged: 1,
                conflicts: 1,
                ..Default::default()
            }
        );
        assert_eq!(cf.deletes.load(Ordering::SeqCst), 1);
        let records = cf.records.lock().await.clone();
        assert!(records.iter().any(|r| r.id == "ext-mx"));
        assert!(records.iter().any(|r| r.id == "ext-taken"));
        assert!(!records.iter().any(|r| r.name == "old.example.com"));

        // Rev 3 drops `app.example.com`, but an external edit drifted its value first -> conflict,
        // zero delete writes.
        let rev3 = deploy_with_dns(
            &store,
            tenant,
            user,
            provider,
            &[("taken.example.com", "A", "192.0.2.30")],
        )
        .await;
        {
            let mut live = cf.records.lock().await;
            let app = live
                .iter_mut()
                .find(|r| r.name == "app.example.com" && r.kind == "A")
                .unwrap();
            app.content = "192.0.2.99".into();
        }
        let r3 = apply_saved_deployment_dns_with_runtime(&runtime, org, tenant, user, rev3, true)
            .await
            .unwrap();
        assert_eq!(
            r3.summary,
            DeploymentDnsApplySummary {
                conflicts: 2,
                ..Default::default()
            }
        );
        assert_eq!(cf.deletes.load(Ordering::SeqCst), 1);

        // Summary audit entries were recorded for every apply run.
        let audit = store
            .audit_records(AuditScope::Tenant(tenant), 0, 50, &AuditFilter::default())
            .await
            .unwrap();
        let apply_events: Vec<_> = audit
            .iter()
            .filter(|entry| entry.action == "deployment_dns.apply")
            .collect();
        assert_eq!(apply_events.len(), 5);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn managed_dns_drift_and_reconcile_detect_external_edits_and_recover_pending() {
        let (store, vault, org, tenant, user, provider) = setup_store_and_provider().await;
        let cf = MockCfState::default();
        cf.seed("ext-mx", "app.example.com", "MX", "10 mail.example.com")
            .await;
        let api_base = start_mock_cf(cf.clone()).await;
        let runtime = DeploymentDnsRuntime {
            store: &store,
            config: &store,
            acme: &store,
            vault: Some(&vault),
            api_base: &api_base,
            technitium_urls: &[],
        };

        // Rev 1: initial reconcile creates both records and reports everything in sync.
        deploy_with_dns(
            &store,
            tenant,
            user,
            provider,
            &[
                ("app.example.com", "A", "192.0.2.10"),
                ("old.example.com", "A", "192.0.2.20"),
            ],
        )
        .await;
        let rec1 = reconcile_managed_dns_with_runtime(&runtime, org, tenant, user, false, true)
            .await
            .unwrap();
        assert!(!rec1.aborted_due_to_drift);
        assert_eq!(
            rec1.summary,
            ManagedDnsReconcileSummary {
                created: 2,
                ..Default::default()
            }
        );
        let drift1 = compute_managed_dns_drift(&runtime, tenant).await.unwrap();
        assert!(!drift1.has_external_drift);
        assert_eq!(
            drift1.summary,
            ManagedDnsDriftSummary {
                in_sync: 2,
                ..Default::default()
            }
        );

        // Rev 2 updates `app.example.com` and drops `old.example.com`; Rev 3 keeps the same shape
        // without ever applying Rev 2 -> `old.example.com` is a multi-revision orphan!
        deploy_with_dns(
            &store,
            tenant,
            user,
            provider,
            &[("app.example.com", "A", "192.0.2.11")],
        )
        .await;
        deploy_with_dns(
            &store,
            tenant,
            user,
            provider,
            &[("app.example.com", "A", "192.0.2.12")],
        )
        .await;
        let drift2 = compute_managed_dns_drift(&runtime, tenant).await.unwrap();
        assert!(!drift2.has_external_drift);
        assert_eq!(
            drift2.summary,
            ManagedDnsDriftSummary {
                out_of_date: 1,
                orphaned: 1,
                ..Default::default()
            }
        );

        // External edit modifies `app.example.com` in Cloudflare -> drift report flags
        // `drifted_value` without exposing the external IP, and `abort_on_drift = true` stops
        // reconciliation before any Cloudflare write occurs.
        {
            let mut live = cf.records.lock().await;
            let app = live
                .iter_mut()
                .find(|r| r.name == "app.example.com" && r.kind == "A")
                .unwrap();
            app.content = "198.51.100.77".into();
        }
        let drift3 = compute_managed_dns_drift(&runtime, tenant).await.unwrap();
        assert!(drift3.has_external_drift);
        assert_eq!(drift3.summary.drifted, 1);
        assert!(
            !serde_json::to_string(&drift3)
                .unwrap()
                .contains("198.51.100.77")
        );

        let writes_before = cf.writes.load(Ordering::SeqCst);
        let aborted = reconcile_managed_dns_with_runtime(&runtime, org, tenant, user, true, true)
            .await
            .unwrap();
        assert!(aborted.aborted_due_to_drift);
        assert_eq!(aborted.summary.conflicts, 1);
        assert_eq!(cf.writes.load(Ordering::SeqCst), writes_before);

        // With `abort_on_drift = false`, the drifted record stays untouched (`conflict`) while the
        // clean multi-revision orphan `old.example.com` is safely deleted.
        let partial = reconcile_managed_dns_with_runtime(&runtime, org, tenant, user, true, false)
            .await
            .unwrap();
        assert!(!partial.aborted_due_to_drift);
        assert_eq!(partial.summary.conflicts, 1);
        assert_eq!(partial.summary.deleted, 1);
        assert_eq!(cf.deletes.load(Ordering::SeqCst), 1);

        // Simulate a crashed create: pending record in ledger + already marked record in Cloudflare.
        let pending_id = Uuid::now_v7();
        cf.records.lock().await.push(MockCfRecord {
            id: "rec-recovered".into(),
            name: "taken.example.com".into(),
            kind: "A".into(),
            content: "192.0.2.30".into(),
            comment: Some(format!("opngw-managed:{pending_id}")),
        });
        store
            .reserve_managed_dns_record(
                &ManagedDnsRecord {
                    id: pending_id,
                    tenant_id: tenant,
                    dns_provider_id: provider,
                    name: "taken.example.com".into(),
                    kind: "A".into(),
                    content: "192.0.2.30".into(),
                    state: "pending".into(),
                    remote_zone_id: None,
                    remote_record_id: None,
                    pending_action: None,
                    pending_content: None,
                    created_at: clock::now(),
                    purpose: None,
                },
                AuditEntry::new(Some(user), "managed_dns.reserve", "test"),
            )
            .await
            .unwrap();
        deploy_with_dns(
            &store,
            tenant,
            user,
            provider,
            &[
                ("app.example.com", "A", "192.0.2.12"),
                ("taken.example.com", "A", "192.0.2.30"),
            ],
        )
        .await;
        let writes_before_recovery = cf.writes.load(Ordering::SeqCst);
        let recovered =
            reconcile_managed_dns_with_runtime(&runtime, org, tenant, user, false, false)
                .await
                .unwrap();
        assert_eq!(recovered.summary.recovered, 1);
        assert_eq!(recovered.summary.unchanged, 1);
        assert_eq!(recovered.summary.conflicts, 1);
        assert_eq!(
            cf.writes.load(Ordering::SeqCst),
            writes_before_recovery,
            "marker recovery must not create a duplicate provider record"
        );

        let audit = store
            .audit_records(AuditScope::Tenant(tenant), 0, 50, &AuditFilter::default())
            .await
            .unwrap();
        let reconcile_events: Vec<_> = audit
            .iter()
            .filter(|entry| entry.action == "managed_dns.reconcile")
            .collect();
        assert_eq!(reconcile_events.len(), 4);
    }
}
