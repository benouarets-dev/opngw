//! Email sending (M22, ADR-0108): sending domains with their DNS plan and verification, sending
//! keys bound to permitted From domains or addresses, and the send API with idempotency keys,
//! a bounded queue per tenant, a rate limit and the delivery status of each message.
//!
//! Domains and keys are managed by members (sessions or management tokens). Messages are sent by
//! members with `config:write` or by a sending key (`Authorization: Bearer opngw_mail_…`), which
//! reaches nothing but the message endpoints of its tenant.

use std::collections::BTreeMap;

use axum::extract::{DefaultBodyLimit, FromRequestParts, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use bytes::Bytes;
use lettre::message::Mailbox;
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::realms::PageQuery;
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::auth::{self, Token};
use crate::clock;
use crate::domain::{Permission, Surface};
use crate::email::plan::{self, PlannedRecord};
use crate::email::survey::{DmarcPolicy, ExistingRecord, Survey};
use crate::email::{self, Email, Outgoing};
use crate::store::{EmailDomain, EmailKey, EmailMessage, Enqueued, MessageStatus, StoreError};

/// Prefix of every sending key (lets secret scanners recognize them).
pub(crate) const KEY_PREFIX: &str = "opngw_mail_";
/// Sending domains per tenant.
const MAX_DOMAINS: i64 = 100;
/// Entries of a key's `allowed_from`.
const MAX_ALLOWED: usize = 20;
/// Request body limit of the send endpoint (JSON escaping makes it larger than the message).
const BODY_LIMIT: usize = 2 * email::MAX_MESSAGE_BYTES;

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/email/domains",
            get(domains).post(add_domain),
        )
        .route(
            "/tenants/{tenant}/email/domains/{domain}",
            get(domain).delete(remove_domain),
        )
        .route(
            "/tenants/{tenant}/email/domains/{domain}/verify",
            post(verify_domain),
        )
        .route("/tenants/{tenant}/email/keys", get(keys).post(create_key))
        .route("/tenants/{tenant}/email/keys/{id}", delete(delete_key))
        .route(
            "/tenants/{tenant}/email/messages",
            get(messages)
                .post(send)
                .layer(DefaultBodyLimit::max(BODY_LIMIT)),
        )
        .route("/tenants/{tenant}/email/messages/{id}", get(message))
}

fn service(state: &AppStateRef) -> ApiResult<&Email> {
    state
        .email
        .as_deref()
        .ok_or_else(|| ApiError::unavailable("email sending is not configured ([email])"))
}

// ------------------------------------------------------------------------------------- domains

/// A sending domain with its DNS plan.
#[derive(Debug, Serialize, ToSchema)]
pub struct EmailDomainView {
    /// The domain mail is sent from, lowercase: the zone or a subdomain of it.
    pub domain: String,
    /// The DNS zone the domain is in.
    pub zone: String,
    /// The labels in front of the zone (`mail`); empty when the domain is the zone itself.
    pub subdomain: String,
    /// `pending` until every required record was found, then `verified` (sending enabled).
    pub status: &'static str,
    /// DKIM selector (`s=`).
    pub selector: String,
    /// The return-path (envelope sender) subdomain.
    pub return_path: String,
    /// How the records get into DNS. Only `manual` for now: copy them into the domain's DNS
    /// provider, then verify.
    pub dns_mode: &'static str,
    /// The records to create, with the result of the last check: only names opngw owns.
    pub records: Vec<PlannedRecord>,
    /// Mail records the zone already has (another provider's MX, SPF, DKIM, DMARC, Autodiscover,
    /// verification and sending subdomains), as found by the last survey: kept as they are, never
    /// changed, replaced or deleted by opngw.
    pub existing: Vec<ExistingRecord>,
    /// The DMARC policy that applies and how mail from opngw meets it; `null` when there is none
    /// (then a DMARC record is proposed).
    pub dmarc: Option<DmarcPolicy>,
    pub checked_at: Option<String>,
    pub verified_at: Option<String>,
    pub created_at: String,
}

/// A page of sending domains by name.
#[derive(Debug, Serialize, ToSchema)]
pub struct EmailDomainPage {
    pub domains: Vec<EmailDomainView>,
    pub total: i64,
}

/// A sending domain to add: a zone and, optionally, a subdomain of it. Without a subdomain opngw
/// sends as the zone itself, next to the zone's existing mail provider; with one (`mail`), From
/// addresses and every opngw record live under `mail.<zone>`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EmailDomainInput {
    /// The DNS zone, e.g. `example.com`.
    #[serde(default)]
    pub zone: Option<String>,
    /// Labels in front of the zone, e.g. `mail` for `mail.example.com`; empty or missing for the
    /// zone itself.
    #[serde(default)]
    pub subdomain: Option<String>,
    /// The full domain instead of `zone` and `subdomain` (its zone is taken to be the domain).
    #[serde(default)]
    pub domain: Option<String>,
}

/// The domain and zone of an input.
fn domain_and_zone(email: &Email, input: &EmailDomainInput) -> ApiResult<(String, String)> {
    let (zone, subdomain) = match (&input.zone, &input.domain) {
        (Some(zone), None) => (domain_name(zone)?, input.subdomain.as_deref().unwrap_or("")),
        (None, Some(domain)) if input.subdomain.is_none() => {
            let domain = domain_name(domain)?;
            return Ok((domain.clone(), domain));
        }
        _ => {
            return Err(ApiError::bad_request(
                "give zone (and optionally subdomain), or domain",
            ));
        }
    };
    let subdomain = subdomain.trim().trim_end_matches('.').to_ascii_lowercase();
    let subdomain = subdomain
        .strip_suffix(&format!(".{zone}"))
        .unwrap_or(&subdomain);
    if subdomain.is_empty() {
        return Ok((zone.clone(), zone));
    }
    if subdomain
        .split('.')
        .any(|label| label == email.config.return_path || label.starts_with('_'))
    {
        return Err(ApiError::bad_request(format!(
            "{subdomain} is reserved (the return path or a service label)"
        )));
    }
    let domain = crate::domains::normalize(&format!("{subdomain}.{zone}"))
        .ok_or_else(|| ApiError::bad_request("not a valid subdomain"))?;
    Ok((domain, zone))
}

fn survey_of(d: &EmailDomain) -> Option<Survey> {
    d.survey
        .clone()
        .and_then(|value| serde_json::from_value(value).ok())
}

fn domain_view(email: &Email, d: EmailDomain) -> EmailDomainView {
    let settings = email.settings();
    let survey = survey_of(&d).unwrap_or_default();
    let mut records = plan::plan(
        &settings,
        &d.domain,
        &d.selector,
        &d.public_key,
        survey.dmarc.is_none(),
    );
    // The statuses of the last check, for records that are still planned the same way.
    let checked: Vec<PlannedRecord> = d
        .last_check
        .and_then(|value| serde_json::from_value(value).ok())
        .unwrap_or_default();
    for record in &mut records {
        if let Some(found) = checked.iter().find(|c| {
            c.purpose == record.purpose && c.name == record.name && c.value == record.value
        }) {
            record.status = found.status;
            record.detail.clone_from(&found.detail);
        }
    }
    EmailDomainView {
        subdomain: d
            .domain
            .strip_suffix(&d.zone)
            .map_or_else(String::new, |rest| rest.trim_end_matches('.').to_owned()),
        zone: d.zone,
        existing: survey.existing,
        dmarc: survey.dmarc,
        status: if d.verified { "verified" } else { "pending" },
        return_path: plan::return_path(&settings, &d.domain),
        dns_mode: "manual",
        selector: d.selector,
        records,
        checked_at: d.checked_at.map(clock::format),
        verified_at: d.verified_at.map(clock::format),
        created_at: clock::format(d.created_at),
        domain: d.domain,
    }
}

/// Adds the MX records of email routing (ADR-0111) to the plan of a domain that receives mail.
async fn with_routing(
    email: &Email,
    id: Uuid,
    mut view: EmailDomainView,
) -> ApiResult<EmailDomainView> {
    if let Some(routing) = &email.routing
        && let Some(found) = routing
            .store
            .routing_domain_of(id)
            .await?
            .filter(|r| r.enabled)
    {
        view.records.extend(super::email_routing::routing_records(
            email,
            routing,
            &found.domain,
            &view.domain,
            Some(&found),
        ));
    }
    Ok(view)
}

fn domain_name(input: &str) -> ApiResult<String> {
    crate::domains::normalize(input).ok_or_else(|| ApiError::bad_request("not a valid domain name"))
}

/// The tenant's sending domains.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/email/domains", tag = "email",
    params(("tenant" = Uuid, Path), PageQuery),
    responses((status = 200, body = EmailDomainPage),
        (status = 503, description = "email sending is not configured")))]
pub async fn domains(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<EmailDomainPage>> {
    tenant_scope(&state, &authed, tenant).await?;
    let email = service(&state)?;
    let (offset, limit) = query.range();
    let (list, total) = email.store.email_domains(tenant, offset, limit).await?;
    Ok(Json(EmailDomainPage {
        domains: {
            let mut views = Vec::with_capacity(list.len());
            for d in list {
                let id = d.id;
                views.push(with_routing(email, id, domain_view(email, d)).await?);
            }
            views
        },
        total,
    }))
}

/// Adds a sending domain: generates its DKIM key (sealed in the vault) and returns the DNS plan.
/// Sending from it starts once `verify` finds the required records.
///
/// The domain is a zone and an optional subdomain. The zone's existing mail records (another
/// provider's MX, SPF, DKIM, DMARC) are surveyed and listed as kept; the plan only adds names
/// opngw owns.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/email/domains", tag = "email",
    request_body = EmailDomainInput, params(("tenant" = Uuid, Path)),
    responses((status = 201, body = EmailDomainView),
        (status = 409, description = "the tenant has the domain already")))]
pub async fn add_domain(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<EmailDomainInput>,
) -> ApiResult<(StatusCode, Json<EmailDomainView>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let email = service(&state)?;
    let (name, zone) = domain_and_zone(email, &input)?;
    super::reserved::check_tenant(&state, tenant, [name.as_str()]).await?;
    let (_, count) = email.store.email_domains(tenant, 0, 1).await?;
    if count >= MAX_DOMAINS {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "rejected",
            format!("a tenant has at most {MAX_DOMAINS} sending domains"),
        ));
    }
    if email.store.email_domain(tenant, &name).await?.is_some() {
        return Err(StoreError::Conflict.into());
    }
    let key = tokio::task::spawn_blocking(email::dkim::generate)
        .await
        .map_err(|e| ApiError::internal(&e))?
        .map_err(|e| ApiError::internal(&e))?;
    // Random, so two tenants adding the same domain never share a selector.
    let id = Uuid::new_v4();
    let selector = format!("opngw{}", &id.simple().to_string()[..8]);
    let survey = email.survey(&zone, &name).await;
    let domain = EmailDomain {
        id,
        tenant_id: tenant,
        survey: Some(serde_json::to_value(&survey).map_err(|e| ApiError::internal(&e))?),
        zone,
        domain: name,
        selector,
        public_key: key.public.clone(),
        sealed_key: email
            .seal_key(id, key.private_pkcs8.as_bytes())
            .map_err(|e| ApiError::internal(&e))?,
        verified: false,
        last_check: None,
        checked_at: None,
        verified_at: None,
        created_at: clock::now(),
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "email.domain.create",
        format!("email-domain:{}", domain.domain),
    )
    .after(serde_json::json!({ "selector": domain.selector, "zone": domain.zone }));
    email.store.create_email_domain(&domain, entry).await?;
    Ok((StatusCode::CREATED, Json(domain_view(email, domain))))
}

async fn find_domain(email: &Email, tenant: Uuid, domain: &str) -> ApiResult<EmailDomain> {
    let name = domain_name(domain)?;
    email
        .store
        .email_domain(tenant, &name)
        .await?
        .ok_or_else(ApiError::not_found)
}

/// A sending domain with its DNS plan and the result of the last check.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/email/domains/{domain}", tag = "email",
    params(("tenant" = Uuid, Path), ("domain" = String, Path)),
    responses((status = 200, body = EmailDomainView)))]
pub async fn domain(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, domain)): Path<(Uuid, String)>,
) -> ApiResult<Json<EmailDomainView>> {
    tenant_scope(&state, &authed, tenant).await?;
    let email = service(&state)?;
    let found = find_domain(email, tenant, &domain).await?;
    Ok(Json(
        with_routing(email, found.id, domain_view(email, found)).await?,
    ))
}

/// Looks up every record of the DNS plan. The domain sends while every required record (DKIM
/// and the return path's SPF) is found; a failed check stops sending until the records are back.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/email/domains/{domain}/verify",
    tag = "email", params(("tenant" = Uuid, Path), ("domain" = String, Path)),
    responses((status = 200, body = EmailDomainView)))]
pub async fn verify_domain(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, domain)): Path<(Uuid, String)>,
) -> ApiResult<Json<EmailDomainView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let email = service(&state)?;
    let mut found = find_domain(email, tenant, &domain).await?;
    let survey = email.survey(&found.zone, &found.domain).await;
    let mut records = plan::plan(
        &email.settings(),
        &found.domain,
        &found.selector,
        &found.public_key,
        survey.dmarc.is_none(),
    );
    plan::check(&*email.dns, &mut records).await;
    let verified = plan::verified(&records);
    let check = serde_json::to_value(&records).map_err(|e| ApiError::internal(&e))?;
    let survey = serde_json::to_value(&survey).map_err(|e| ApiError::internal(&e))?;
    let now = clock::now();
    let entry = audit(
        &authed,
        org,
        tenant,
        "email.domain.verify",
        format!("email-domain:{}", found.domain),
    )
    .before(serde_json::json!({ "verified": found.verified }))
    .after(serde_json::json!({ "verified": verified }));
    email
        .store
        .record_email_check(found.id, &check, &survey, verified, now, entry)
        .await?;
    if verified {
        found.verified_at = found.verified_at.or(Some(now));
    } else {
        found.verified_at = None;
    }
    found.verified = verified;
    found.last_check = Some(check);
    found.survey = Some(survey);
    found.checked_at = Some(now);
    Ok(Json(
        with_routing(email, found.id, domain_view(email, found)).await?,
    ))
}

/// Removes a sending domain and its DKIM key; waiting messages from it fail. Its DNS records
/// stay until they are removed at the DNS provider.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/email/domains/{domain}", tag = "email",
    params(("tenant" = Uuid, Path), ("domain" = String, Path)),
    responses((status = 204)))]
pub async fn remove_domain(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, domain)): Path<(Uuid, String)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let email = service(&state)?;
    let name = domain_name(&domain)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "email.domain.delete",
        format!("email-domain:{name}"),
    );
    email
        .store
        .delete_email_domain(tenant, &name, entry)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------- keys

/// A sending key without its secret.
#[derive(Debug, Serialize, ToSchema)]
pub struct EmailKeyView {
    pub id: Uuid,
    pub name: String,
    /// Domains (`example.com`, any address there) or addresses (`noreply@example.com`) it may
    /// send from.
    pub allowed_from: Vec<String>,
    /// The application it belongs to, if any.
    pub application_id: Option<Uuid>,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

/// A page of sending keys by name.
#[derive(Debug, Serialize, ToSchema)]
pub struct EmailKeyPage {
    pub keys: Vec<EmailKeyView>,
    pub total: i64,
}

/// A sending key to create.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EmailKeyInput {
    /// 1–100 characters.
    pub name: String,
    /// 1–20 domains or addresses on the tenant's sending domains.
    pub allowed_from: Vec<String>,
    /// Ties the key to an application of the tenant (shown in the console and the audit log).
    #[serde(default)]
    pub application_id: Option<Uuid>,
}

/// A created sending key with its secret (shown only now).
#[derive(Serialize, ToSchema)]
pub struct CreatedEmailKey {
    #[serde(flatten)]
    pub key: EmailKeyView,
    /// `opngw_mail_…`, sent as `Authorization: Bearer …`.
    pub secret: String,
}

impl std::fmt::Debug for CreatedEmailKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreatedEmailKey")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

fn key_view(k: EmailKey) -> EmailKeyView {
    EmailKeyView {
        id: k.id,
        name: k.name,
        allowed_from: k.allowed_from,
        application_id: k.application_id,
        created_at: clock::format(k.created_at),
        last_used_at: k.last_used_at.map(clock::format),
    }
}

/// The tenant's sending keys (without secrets).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/email/keys", tag = "email",
    params(("tenant" = Uuid, Path), PageQuery),
    responses((status = 200, body = EmailKeyPage)))]
pub async fn keys(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<EmailKeyPage>> {
    tenant_scope(&state, &authed, tenant).await?;
    let email = service(&state)?;
    let (offset, limit) = query.range();
    let (list, total) = email.store.email_keys(tenant, offset, limit).await?;
    Ok(Json(EmailKeyPage {
        keys: list.into_iter().map(key_view).collect(),
        total,
    }))
}

/// Creates a sending key bound to From domains or addresses; the secret is not shown again.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/email/keys", tag = "email",
    request_body = EmailKeyInput, params(("tenant" = Uuid, Path)),
    responses((status = 201, body = CreatedEmailKey)))]
pub async fn create_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<EmailKeyInput>,
) -> ApiResult<(StatusCode, Json<CreatedEmailKey>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let email = service(&state)?;
    let name = input.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::bad_request("name must have 1–100 characters"));
    }
    if input.allowed_from.is_empty() || input.allowed_from.len() > MAX_ALLOWED {
        return Err(ApiError::bad_request(format!(
            "allowed_from lists 1–{MAX_ALLOWED} domains or addresses"
        )));
    }
    let mut allowed = Vec::new();
    for entry in &input.allowed_from {
        let entry = entry.trim().to_ascii_lowercase();
        let domain = match entry.split_once('@') {
            Some((_, domain)) => {
                entry
                    .parse::<lettre::Address>()
                    .map_err(|_| ApiError::bad_request(format!("{entry} is not an address")))?;
                domain.to_owned()
            }
            None => domain_name(&entry)?,
        };
        if email.store.email_domain(tenant, &domain).await?.is_none() {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "unknown_domain",
                format!("{domain} is not a sending domain of this tenant; add it first"),
            ));
        }
        let entry = if entry.contains('@') { entry } else { domain };
        if !allowed.contains(&entry) {
            allowed.push(entry);
        }
    }
    let token = Token::generate();
    let secret = format!("{KEY_PREFIX}{}", token.secret);
    let key = EmailKey {
        id: Uuid::now_v7(),
        tenant_id: tenant,
        name,
        token_hash: auth::hash_token(&secret),
        allowed_from: allowed,
        application_id: input.application_id,
        created_at: clock::now(),
        last_used_at: None,
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "email.key.create",
        format!("email-key:{}", key.id),
    )
    .after(serde_json::json!({
        "name": key.name,
        "allowed_from": key.allowed_from,
        "application_id": key.application_id,
    }));
    email.store.create_email_key(&key, entry).await?;
    Ok((
        StatusCode::CREATED,
        Json(CreatedEmailKey {
            key: key_view(key),
            secret,
        }),
    ))
}

/// Revokes a sending key.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/email/keys/{id}", tag = "email",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 204)))]
pub async fn delete_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let email = service(&state)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "email.key.delete",
        format!("email-key:{id}"),
    );
    email.store.delete_email_key(tenant, id, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------------------------ messages

/// Who calls the message endpoints: a sending key, or a member.
#[derive(Debug)]
pub enum Caller {
    Key(EmailKey),
    Member(Authed),
}

impl FromRequestParts<AppStateRef> for Caller {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppStateRef) -> Result<Self, ApiError> {
        let bearer = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim);
        let Some(secret) = bearer.filter(|b| b.starts_with(KEY_PREFIX)) else {
            return Authed::from_request_parts(parts, state)
                .await
                .map(Self::Member);
        };
        // Sending keys work on the public API only, like management tokens.
        if state.surface != Surface::Tenant {
            return Err(ApiError::unauthorized());
        }
        let email = service(state)?;
        let key = email
            .store
            .email_key_by_hash(&auth::hash_token(secret))
            .await?
            .ok_or_else(ApiError::unauthorized)?;
        let now = clock::now();
        if key
            .last_used_at
            .is_none_or(|at| now - at > time::Duration::minutes(1))
        {
            email.store.touch_email_key(key.id, now).await?;
        }
        Ok(Self::Key(key))
    }
}

impl Caller {
    /// The organization of the tenant, if the caller reaches it with `permission`.
    async fn reach(
        &self,
        state: &AppStateRef,
        tenant: Uuid,
        permission: Permission,
    ) -> ApiResult<Uuid> {
        match self {
            Self::Key(key) => {
                if key.tenant_id != tenant {
                    return Err(ApiError::new(
                        StatusCode::FORBIDDEN,
                        "key_scope",
                        "a sending key only reaches its own tenant",
                    ));
                }
                let found = state
                    .store
                    .tenant(tenant)
                    .await?
                    .ok_or_else(ApiError::not_found)?;
                Ok(found.organization_id)
            }
            Self::Member(authed) => {
                let (org, scope) = tenant_scope(state, authed, tenant).await?;
                authed.require(permission, scope)?;
                Ok(org)
            }
        }
    }

    fn key(&self) -> Option<&EmailKey> {
        match self {
            Self::Key(key) => Some(key),
            Self::Member(_) => None,
        }
    }
}

/// A message to send.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SendInput {
    /// `noreply@example.com` or `Shop <noreply@example.com>`, on a verified sending domain of the
    /// tenant (and allowed for the sending key).
    pub from: String,
    /// Recipients; To, Cc and Bcc together at most `max_recipients` (default 50).
    pub to: Vec<String>,
    /// Copies, in the headers.
    #[serde(default)]
    pub cc: Vec<String>,
    /// Receive the message without appearing in its headers.
    #[serde(default)]
    pub bcc: Vec<String>,
    /// Where replies go.
    #[serde(default)]
    pub reply_to: Option<String>,
    /// 1–998 characters.
    pub subject: String,
    /// Plain text; `text`, `html` or both.
    #[serde(default)]
    pub text: Option<String>,
    /// HTML; with `text`, a multipart/alternative message.
    #[serde(default)]
    pub html: Option<String>,
    /// Extra headers: `X-…` (except `X-Opngw-…`), `List-Unsubscribe`, `List-Unsubscribe-Post`,
    /// `In-Reply-To`, `References`.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

/// A message and its delivery status (never its content).
#[derive(Debug, Serialize, ToSchema)]
pub struct EmailMessageView {
    pub id: Uuid,
    /// `queued`, `deferred` (a temporary failure; tried again at `next_attempt_at`), `sent`
    /// (accepted by the relay) or `failed` (rejected, or out of attempts; see `last_error`).
    pub status: &'static str,
    pub from: String,
    /// Envelope recipients (To, Cc and Bcc).
    pub recipients: Vec<String>,
    /// Bytes of the message.
    pub size: i64,
    pub attempts: i64,
    pub last_error: Option<String>,
    pub idempotency_key: Option<String>,
    /// The sending key it came with; `null` for members.
    pub key_id: Option<Uuid>,
    pub created_at: String,
    pub updated_at: String,
    /// When the next attempt is due (`queued` and `deferred` only).
    pub next_attempt_at: Option<String>,
    pub sent_at: Option<String>,
}

/// A page of messages, newest first.
#[derive(Debug, Serialize, ToSchema)]
pub struct EmailMessagePage {
    pub messages: Vec<EmailMessageView>,
    pub total: i64,
}

fn message_view(m: EmailMessage) -> EmailMessageView {
    let waiting = matches!(m.status, MessageStatus::Queued | MessageStatus::Deferred);
    EmailMessageView {
        id: m.id,
        status: m.status.as_str(),
        from: m.from_address,
        recipients: m.recipients,
        size: m.size,
        attempts: m.attempts,
        last_error: m.last_error,
        idempotency_key: m.idempotency_key,
        key_id: m.key_id,
        created_at: clock::format(m.created_at),
        updated_at: clock::format(m.updated_at),
        next_attempt_at: waiting.then(|| clock::format(m.next_attempt_at)),
        sent_at: m.sent_at.map(clock::format),
    }
}

fn mailbox(field: &str, text: &str) -> ApiResult<Mailbox> {
    text.trim()
        .parse::<Mailbox>()
        .map_err(|_| ApiError::bad_request(format!("{field}: {text:?} is not an address")))
}

fn mailboxes(field: &str, list: &[String]) -> ApiResult<Vec<Mailbox>> {
    list.iter().map(|t| mailbox(field, t)).collect()
}

/// Whether `allowed` (domains or addresses) covers the address `from` at `domain`.
fn permitted(allowed: &[String], from: &str, domain: &str) -> bool {
    allowed.iter().any(|entry| {
        if entry.contains('@') {
            entry.eq_ignore_ascii_case(from)
        } else {
            entry.eq_ignore_ascii_case(domain)
        }
    })
}

fn idempotency_key(headers: &HeaderMap) -> ApiResult<Option<String>> {
    let Some(value) = headers.get("idempotency-key") else {
        return Ok(None);
    };
    let key = value
        .to_str()
        .ok()
        .map(str::trim)
        .filter(|k| !k.is_empty() && k.len() <= 255)
        .ok_or_else(|| {
            ApiError::bad_request("Idempotency-Key is 1–255 visible ASCII characters")
        })?;
    Ok(Some(key.to_owned()))
}

/// A message that passed the checks of the send endpoint.
struct Checked {
    outgoing: Outgoing,
    from_address: String,
    from_domain: String,
    /// Envelope recipients, lowercase, without duplicates.
    recipients: Vec<String>,
}

/// Checks From (verified domain, permitted for the key), the recipients and the subject.
async fn check_message(
    email: &Email,
    caller: &Caller,
    tenant: Uuid,
    input: SendInput,
) -> ApiResult<Checked> {
    let from = mailbox("from", &input.from)?;
    let from_address = from.email.to_string().to_ascii_lowercase();
    let from_domain = from.email.domain().to_ascii_lowercase();
    if let Some(key) = caller.key()
        && !permitted(&key.allowed_from, &from_address, &from_domain)
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "from_not_allowed",
            format!("this sending key may not send from {from_address}"),
        ));
    }
    match email.store.email_domain(tenant, &from_domain).await? {
        Some(domain) if domain.verified => {}
        _ => {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "domain_not_verified",
                format!("{from_domain} is not a verified sending domain of this tenant"),
            ));
        }
    }
    let outgoing = Outgoing {
        to: mailboxes("to", &input.to)?,
        cc: mailboxes("cc", &input.cc)?,
        bcc: mailboxes("bcc", &input.bcc)?,
        reply_to: input
            .reply_to
            .as_deref()
            .map(|r| mailbox("reply_to", r))
            .transpose()?,
        subject: input.subject.clone(),
        text: input.text,
        html: input.html,
        headers: input.headers.into_iter().collect(),
        from,
    };
    if outgoing.to.is_empty() {
        return Err(ApiError::bad_request("to needs at least one recipient"));
    }
    if input.subject.trim().is_empty() || input.subject.chars().count() > 998 {
        return Err(ApiError::bad_request("subject must have 1–998 characters"));
    }
    let mut recipients: Vec<String> = Vec::new();
    for mailbox in outgoing.to.iter().chain(&outgoing.cc).chain(&outgoing.bcc) {
        let address = mailbox.email.to_string().to_ascii_lowercase();
        if !recipients.contains(&address) {
            recipients.push(address);
        }
    }
    if recipients.len() > email.config.max_recipients {
        return Err(ApiError::bad_request(format!(
            "at most {} recipients (to, cc and bcc together)",
            email.config.max_recipients
        )));
    }
    Ok(Checked {
        outgoing,
        from_address,
        from_domain,
        recipients,
    })
}

/// Sends a message: checks From, recipients and limits, queues it and answers at once (202);
/// the worker signs it with the domain's DKIM key and hands it to the relay. The delivery status
/// is at `GET …/email/messages/{id}`. With an `Idempotency-Key` header, the same request within
/// 24 hours returns the first message (200, `Idempotent-Replayed: true`) instead of sending again.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/email/messages", tag = "email",
    request_body = SendInput,
    params(("tenant" = Uuid, Path),
        ("Idempotency-Key" = Option<String>, Header, description = "1–255 characters; replays return the first message")),
    responses((status = 202, body = EmailMessageView, description = "queued"),
        (status = 200, body = EmailMessageView, description = "replay of an idempotency key"),
        (status = 403, description = "From is not allowed for the key, or the key's tenant differs"),
        (status = 409, description = "the idempotency key was used for a different request"),
        (status = 413, description = "the message is larger than max_message_bytes"),
        (status = 422, description = "From is not on a verified sending domain"),
        (status = 429, description = "rate limit or queue limit reached (Retry-After)")))]
pub async fn send(
    State(state): State<AppStateRef>,
    caller: Caller,
    Path(tenant): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let org = caller
        .reach(&state, tenant, Permission::ConfigWrite)
        .await?;
    let email = service(&state)?;
    let input: SendInput = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request(format!("invalid request body: {e}")))?;
    let idempotency = idempotency_key(&headers)?;
    let request_hash = digest(&SHA256, &body).as_ref().to_vec();

    let checked = check_message(email, &caller, tenant, input).await?;
    let id = Uuid::now_v7();
    let content = email::compose(&checked.outgoing, id).map_err(ApiError::bad_request)?;
    if content.len() > email.config.max_message_bytes {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too_large",
            format!(
                "the message has {} bytes; at most {} are allowed",
                content.len(),
                email.config.max_message_bytes
            ),
        ));
    }
    if let Err(wait) = email.take(tenant) {
        return Ok(too_many(
            "rate_limited",
            "the tenant sends faster than its rate limit",
            wait.as_secs().max(1),
        ));
    }
    let now = clock::now();
    let size = i64::try_from(content.len()).unwrap_or(i64::MAX);
    let message = EmailMessage {
        id,
        tenant_id: tenant,
        key_id: caller.key().map(|k| k.id),
        idempotency_key: idempotency,
        request_hash,
        from_address: checked.from_address,
        from_domain: checked.from_domain,
        recipients: checked.recipients,
        size,
        status: MessageStatus::Queued,
        attempts: 0,
        last_error: None,
        next_attempt_at: now,
        created_at: now,
        updated_at: now,
        sent_at: None,
    };
    let sealed = email
        .seal_content(id, &content)
        .map_err(|e| ApiError::internal(&e))?;
    // Who sent what to how many, never the content (subject and bodies stay out of the log).
    let details = serde_json::json!({
        "from": message.from_address,
        "recipients": message.recipients.len(),
        "size": size,
        "key": message.key_id,
        "idempotency_key": message.idempotency_key,
    });
    let entry = match &caller {
        Caller::Member(authed) => audit(
            authed,
            org,
            tenant,
            "email.send",
            format!("email-message:{id}"),
        ),
        Caller::Key(_) => AuditEntry::new(None, "email.send", format!("email-message:{id}"))
            .org(org)
            .tenant(tenant),
    }
    .after(details);
    let window = now - time::Duration::hours(email::IDEMPOTENCY_HOURS);
    let limit = i64::from(email.config.queue_limit);
    let result = email
        .store
        .enqueue_email(&message, &sealed, limit, window, entry)
        .await;
    answer(email, message, result)
}

/// The response to a send: queued, a replay of an idempotency key, or why not.
fn answer(
    email: &Email,
    message: EmailMessage,
    result: Result<Enqueued, StoreError>,
) -> ApiResult<Response> {
    let tenant = message.tenant_id;
    match result {
        Ok(Enqueued::New) => {
            email.wake();
            Ok((StatusCode::ACCEPTED, Json(message_view(message))).into_response())
        }
        Ok(Enqueued::Existing(earlier)) => {
            email.give_back(tenant);
            if earlier.request_hash != message.request_hash {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "idempotency_conflict",
                    "this Idempotency-Key was used for a different request",
                ));
            }
            let mut response = (StatusCode::OK, Json(message_view(*earlier))).into_response();
            response
                .headers_mut()
                .insert("idempotent-replayed", HeaderValue::from_static("true"));
            Ok(response)
        }
        Err(StoreError::Rejected(reason)) => {
            email.give_back(tenant);
            Ok(too_many("queue_full", reason, 60))
        }
        Err(error) => {
            email.give_back(tenant);
            Err(error.into())
        }
    }
}

fn too_many(code: &'static str, message: &str, retry_after: u64) -> Response {
    let mut response =
        ApiError::new(StatusCode::TOO_MANY_REQUESTS, code, message.to_owned()).into_response();
    if let Ok(value) = HeaderValue::from_str(&retry_after.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

/// The tenant's messages, newest first (a sending key sees its own only).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/email/messages", tag = "email",
    params(("tenant" = Uuid, Path), PageQuery),
    responses((status = 200, body = EmailMessagePage)))]
pub async fn messages(
    State(state): State<AppStateRef>,
    caller: Caller,
    Path(tenant): Path<Uuid>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<EmailMessagePage>> {
    caller.reach(&state, tenant, Permission::ConfigRead).await?;
    let email = service(&state)?;
    let (offset, limit) = query.range();
    let (list, total) = email
        .store
        .email_messages(tenant, caller.key().map(|k| k.id), offset, limit)
        .await?;
    Ok(Json(EmailMessagePage {
        messages: list.into_iter().map(message_view).collect(),
        total,
    }))
}

/// A message's delivery status (a sending key sees its own only).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/email/messages/{id}", tag = "email",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = EmailMessageView)))]
pub async fn message(
    State(state): State<AppStateRef>,
    caller: Caller,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<EmailMessageView>> {
    caller.reach(&state, tenant, Permission::ConfigRead).await?;
    let email = service(&state)?;
    let found = email
        .store
        .email_message(tenant, id)
        .await?
        .filter(|m| caller.key().is_none_or(|k| m.key_id == Some(k.id)))
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(message_view(found)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_permit_domains_or_single_addresses() {
        let allowed = vec!["example.com".to_owned(), "billing@shop.example".to_owned()];
        assert!(permitted(&allowed, "a@example.com", "example.com"));
        assert!(permitted(&allowed, "billing@shop.example", "shop.example"));
        assert!(!permitted(&allowed, "sales@shop.example", "shop.example"));
        assert!(!permitted(
            &allowed,
            "a@mail.example.com",
            "mail.example.com"
        ));
    }
}
