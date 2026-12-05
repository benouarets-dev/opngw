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

use super::AppState;
use super::config::{audit, tenant_scope};
use super::realms::PageQuery;
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::auth::{self, Token};
use crate::clock;
use crate::domain::{Permission, Surface};
use crate::email::plan::{self, PlannedRecord};
use crate::email::survey::{DmarcPolicy, ExistingRecord, Survey};
use crate::email::{self, Email, MAX_MESSAGE_BYTES, Outgoing};
use crate::store::{
    EmailDomain, EmailKey, EmailMessage, Enqueued, MessageFilter, MessageStatus, StoreError,
};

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
            get(domain).patch(update_domain).delete(remove_domain),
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

pub(super) fn service(state: &AppStateRef) -> ApiResult<&Email> {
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
    /// How the records get into DNS: `manual` (copy them into the domain's DNS provider, then
    /// verify) or `automatic` (opngw created them through `dns_provider_id`, ADR-0108 §13).
    pub dns_mode: String,
    /// The DNS provider automatic DNS uses.
    pub dns_provider_id: Option<Uuid>,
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
    /// Sending is on; off rejects sends with `sending_disabled` (ADR-0117 §7).
    pub enabled: bool,
    /// A send with a suppressed recipient drops that recipient and delivers to the rest instead
    /// of failing (default off; ADR-0117 §6).
    pub drop_suppressed_recipients: bool,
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
pub(super) fn domain_and_zone(
    email: &Email,
    input: &EmailDomainInput,
) -> ApiResult<(String, String)> {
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

pub(super) fn survey_of(d: &EmailDomain) -> Option<Survey> {
    d.survey
        .clone()
        .and_then(|value| serde_json::from_value(value).ok())
}

pub(super) fn domain_view(email: &Email, d: EmailDomain) -> EmailDomainView {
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
    let tracked = crate::email::autodns::tracked(d.dns_records.as_ref());
    crate::email::autodns::mark_managed(&mut records, &tracked);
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
        dns_mode: d.dns_mode,
        dns_provider_id: d.dns_provider_id,
        selector: d.selector,
        records,
        checked_at: d.checked_at.map(clock::format),
        verified_at: d.verified_at.map(clock::format),
        created_at: clock::format(d.created_at),
        enabled: d.enabled,
        drop_suppressed_recipients: d.drop_suppressed_recipients,
        domain: d.domain,
    }
}

/// Adds the MX records of email routing (ADR-0111) to the plan of a domain that receives mail;
/// without routing for the domain, the return path's MX at the edges when the operator runs no
/// bounce host, so bounces and complaints come back (ADR-0108 §12).
pub(super) async fn with_routing(
    email: &Email,
    domain: &EmailDomain,
    mut view: EmailDomainView,
) -> ApiResult<EmailDomainView> {
    if let Some(routing) = &email.routing {
        if let Some(found) = routing
            .store
            .routing_domain_of(domain.id)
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
        } else if email.config.bounce_mx.is_none() {
            view.records.extend(
                crate::email::routing::plan(&routing.config, email, &view.domain, &view.domain)
                    .into_iter()
                    .filter(|r| r.purpose == plan::Purpose::RoutingBounceMx),
            );
        }
    }
    let tracked = crate::email::autodns::tracked(domain.dns_records.as_ref());
    crate::email::autodns::mark_managed(&mut view.records, &tracked);
    Ok(view)
}

pub(super) fn domain_name(input: &str) -> ApiResult<String> {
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
                views.push(with_routing(email, &d, domain_view(email, d.clone())).await?);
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
    if email.store.email_domain(tenant, &name).await?.is_some() {
        return Err(StoreError::Conflict.into());
    }
    let domain = create_domain(
        &state,
        email,
        &authed,
        (org, tenant),
        (name, zone),
        true,
        None,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(domain_view(email, domain))))
}

/// Creates a sending domain: checks the reserved names and the tenant's limit, generates the
/// DKIM key (sealed in the vault), surveys the zone and stores the domain, `pending`.
/// `Conflict` when the tenant has it already.
pub(super) async fn create_domain(
    state: &AppStateRef,
    email: &Email,
    authed: &Authed,
    (org, tenant): (Uuid, Uuid),
    (name, zone): (String, String),
    enabled: bool,
    onboarding: Option<serde_json::Value>,
) -> ApiResult<EmailDomain> {
    super::reserved::check_tenant(state, tenant, [name.as_str()]).await?;
    let (_, count) = email.store.email_domains(tenant, 0, 1).await?;
    if count >= MAX_DOMAINS {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "rejected",
            format!("a tenant has at most {MAX_DOMAINS} sending domains"),
        ));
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
        dns_mode: "manual".into(),
        dns_provider_id: None,
        dns_records: None,
        enabled,
        drop_suppressed_recipients: false,
        onboarding,
    };
    let entry = audit(
        authed,
        org,
        tenant,
        "email.domain.create",
        format!("email-domain:{}", domain.domain),
    )
    .after(serde_json::json!({ "selector": domain.selector, "zone": domain.zone }));
    email.store.create_email_domain(&domain, entry).await?;
    Ok(domain)
}

pub(super) async fn find_domain(
    email: &Email,
    tenant: Uuid,
    domain: &str,
) -> ApiResult<EmailDomain> {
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
        with_routing(email, &found, domain_view(email, found.clone())).await?,
    ))
}

/// Settings of a sending domain to change; a missing field stays as it is.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EmailDomainSettings {
    /// Turns sending on or off (wrangler's `email sending enable`/`disable`).
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Drop suppressed recipients instead of failing the send.
    #[serde(default)]
    pub drop_suppressed_recipients: Option<bool>,
}

/// Changes the settings of a sending domain (ADR-0117 §7).
#[utoipa::path(patch, path = "/api/v1/tenants/{tenant}/email/domains/{domain}", tag = "email",
    request_body = EmailDomainSettings,
    params(("tenant" = Uuid, Path), ("domain" = String, Path)),
    responses((status = 200, body = EmailDomainView)))]
pub async fn update_domain(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, domain)): Path<(Uuid, String)>,
    Json(input): Json<EmailDomainSettings>,
) -> ApiResult<Json<EmailDomainView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let email = service(&state)?;
    let found = find_domain(email, tenant, &domain).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "email.domain.update",
        format!("email-domain:{}", found.domain),
    )
    .after(serde_json::json!({
        "enabled": input.enabled,
        "drop_suppressed_recipients": input.drop_suppressed_recipients,
    }));
    email
        .store
        .set_email_domain_settings(
            found.id,
            input.enabled,
            input.drop_suppressed_recipients,
            entry,
        )
        .await?;
    let found = find_domain(email, tenant, &domain).await?;
    Ok(Json(
        with_routing(email, &found, domain_view(email, found.clone())).await?,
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
    let found = find_domain(email, tenant, &domain).await?;
    let found = check_domain(email, &authed, (org, tenant), found).await?;
    Ok(Json(
        with_routing(email, &found, domain_view(email, found.clone())).await?,
    ))
}

/// Surveys the zone and looks up every record of the sending plan; stores the check (sending
/// waits for every required record) and returns the domain as checked.
pub(super) async fn check_domain(
    email: &Email,
    authed: &Authed,
    (org, tenant): (Uuid, Uuid),
    mut found: EmailDomain,
) -> ApiResult<EmailDomain> {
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
        authed,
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
    Ok(found)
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
    if let Some(found) = email.store.email_domain(tenant, &name).await?
        && !crate::email::autodns::tracked(found.dns_records.as_ref()).is_empty()
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "dns_records_tracked",
            "automatic DNS created records for this domain; roll them back first \
             (POST …/dns/rollback)",
        ));
    }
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
    /// The SMTP submission username of a key created with `smtp` (the key is the password).
    pub smtp_username: Option<String>,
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
    /// Also an SMTP submission credential (needs `application_id`): the key gets a username
    /// (ADR-0108 §10).
    #[serde(default)]
    pub smtp: bool,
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
        smtp_username: k.smtp_username,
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
    if input.smtp && input.application_id.is_none() {
        return Err(ApiError::bad_request(
            "an SMTP credential belongs to an application: set application_id",
        ));
    }
    let smtp_username = input.smtp.then(|| {
        let id = Uuid::new_v4().simple().to_string();
        format!("opngw-smtp-{}", &id[..10])
    });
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
        smtp_username,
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
        "smtp_username": key.smtp_username,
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
    pub(super) async fn reach(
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

    pub(super) fn key(&self) -> Option<&EmailKey> {
        match self {
            Self::Key(key) => Some(key),
            Self::Member(_) => None,
        }
    }
}

/// An address with a display name: `{address, name}` (REST) or `{email, name}` (the Workers
/// binding's `EmailAddress`).
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NamedAddress {
    #[serde(alias = "email")]
    pub address: String,
    #[serde(default)]
    pub name: Option<String>,
}

/// `a@example.com`, `Name <a@example.com>`, or `{address, name}` (ADR-0117 §1).
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(untagged)]
pub enum AddressInput {
    Text(String),
    Named(NamedAddress),
}

impl From<&str> for AddressInput {
    fn from(text: &str) -> Self {
        Self::Text(text.to_owned())
    }
}

/// One address or a list of them.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(untagged)]
pub enum Recipients {
    // Lists first: an address object could otherwise be read from a one-element array.
    Many(Vec<AddressInput>),
    One(AddressInput),
}

impl Default for Recipients {
    fn default() -> Self {
        Self::Many(Vec::new())
    }
}

impl Recipients {
    fn list(&self) -> Vec<AddressInput> {
        match self {
            Self::One(one) => vec![one.clone()],
            Self::Many(many) => many.clone(),
        }
    }

    fn is_empty(&self) -> bool {
        matches!(self, Self::Many(many) if many.is_empty())
    }
}

/// A file of a message (ADR-0108 §9, ADR-0117 §1).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AttachmentInput {
    /// 1–255 characters.
    pub filename: String,
    /// Base64.
    pub content: String,
    /// MIME type, `type/subtype`; default `application/octet-stream`.
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
    /// Deprecated: `type` (removed in 0.3.0).
    #[serde(default)]
    pub content_type: Option<String>,
    /// `attachment` (default) or `inline` (with `content_id`, referenced as `cid:` in HTML).
    #[serde(default)]
    pub disposition: Option<String>,
    #[serde(default, alias = "contentId")]
    pub content_id: Option<String>,
}

/// A message to send: Cloudflare's `EmailBuilder` (ADR-0117 §1); on the deprecated
/// `…/email/messages` also a raw message (`from`, `to`, `raw`).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SendInput {
    /// `noreply@example.com`, `Shop <noreply@example.com>` or `{address, name}`, on a verified
    /// sending domain of the tenant (and allowed for the sending key or binding). For a raw
    /// message: the envelope sender, equal to the address of its `From` header.
    #[schema(value_type = Object)]
    pub from: AddressInput,
    /// Recipients (an address or a list); To, Cc and Bcc together at most 50, at least one.
    #[serde(default)]
    #[schema(value_type = Object)]
    pub to: Recipients,
    /// Copies, in the headers.
    #[serde(default)]
    #[schema(value_type = Object)]
    pub cc: Recipients,
    /// Receive the message without appearing in its headers.
    #[serde(default)]
    #[schema(value_type = Object)]
    pub bcc: Recipients,
    /// Where replies go.
    #[serde(default, alias = "replyTo")]
    #[schema(value_type = Option<Object>)]
    pub reply_to: Option<AddressInput>,
    /// 1–998 characters (structured messages).
    #[serde(default)]
    pub subject: Option<String>,
    /// Plain text; `text`, `html` or both.
    #[serde(default)]
    pub text: Option<String>,
    /// HTML; with `text`, a multipart/alternative message.
    #[serde(default)]
    pub html: Option<String>,
    /// Custom headers after Cloudflare's rules: `X-…` (except `X-Opngw-…`) and the allowlist
    /// (ADR-0117 §5).
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Files, at most 32.
    #[serde(default)]
    pub attachments: Vec<AttachmentInput>,
    /// opngw: adds a one-click unsubscribe link (RFC 8058) for the message's only recipient.
    #[serde(default)]
    pub unsubscribe: bool,
    /// Deprecated (`…/email/sending/send_raw`): a whole MIME message, base64; with it only
    /// `from` and `to`.
    #[serde(default)]
    pub raw: Option<String>,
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
    /// The sending key it came with; `null` for members and bindings.
    pub key_id: Option<Uuid>,
    /// `api` (a member), `key`, `binding` or `smtp`.
    pub source: String,
    /// The application of a binding or SMTP send.
    pub application_id: Option<Uuid>,
    /// The environment and binding of a binding send.
    pub environment: Option<String>,
    pub binding: Option<String>,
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

pub(crate) fn message_view(m: EmailMessage) -> EmailMessageView {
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
        source: m.source,
        application_id: m.application_id,
        environment: m.environment,
        binding: m.binding,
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

fn address_mailbox(field: &str, address: &AddressInput) -> ApiResult<Mailbox> {
    match address {
        AddressInput::Text(text) => mailbox(field, text),
        AddressInput::Named(named) => {
            let email = named.address.trim().parse().map_err(|_| {
                ApiError::bad_request(format!("{field}: {:?} is not an address", named.address))
            })?;
            let name = named
                .name
                .as_deref()
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .map(str::to_owned);
            if name.as_deref().is_some_and(|n| n.contains(['\r', '\n'])) {
                return Err(ApiError::bad_request(format!(
                    "{field}: a name has no line breaks"
                )));
            }
            Ok(Mailbox::new(name, email))
        }
    }
}

fn mailboxes(field: &str, list: &Recipients) -> ApiResult<Vec<Mailbox>> {
    list.list()
        .iter()
        .map(|a| address_mailbox(field, a))
        .collect()
}

/// Whether `allowed` (domains or addresses) covers the address `from` at `domain`.
pub(crate) fn permitted(allowed: &[String], from: &str, domain: &str) -> bool {
    allowed.iter().any(|entry| {
        if entry.contains('@') {
            entry.eq_ignore_ascii_case(from)
        } else {
            entry.eq_ignore_ascii_case(domain)
        }
    })
}

pub(crate) fn idempotency_key(headers: &HeaderMap) -> ApiResult<Option<String>> {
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

/// Who sends a message (ADR-0108 §3, §8, §10).
#[derive(Debug, Clone, Copy)]
pub(crate) enum Origin<'a> {
    /// A member (session or management token).
    Member(&'a Authed),
    /// A sending key through the HTTPS API.
    Key(&'a EmailKey),
    /// A sending key through SMTP submission.
    Smtp(&'a EmailKey),
    /// An application's email binding through the bindings proxy.
    Binding {
        application: Uuid,
        environment: &'a str,
        binding: &'a str,
        policy: &'a opngw_core::manifest::EmailPolicy,
    },
}

impl Origin<'_> {
    fn key(&self) -> Option<&EmailKey> {
        match self {
            Self::Key(key) | Self::Smtp(key) => Some(key),
            _ => None,
        }
    }

    fn source(&self) -> &'static str {
        match self {
            Self::Member(_) => "api",
            Self::Key(_) => "key",
            Self::Smtp(_) => "smtp",
            Self::Binding { .. } => "binding",
        }
    }
}

/// Why a message was not taken: the API error, and for 429 when to try again.
#[derive(Debug)]
pub(crate) struct Refused {
    pub error: ApiError,
    pub retry_after: Option<u64>,
}

impl From<ApiError> for Refused {
    fn from(error: ApiError) -> Self {
        Self {
            error,
            retry_after: None,
        }
    }
}

impl From<StoreError> for Refused {
    fn from(error: StoreError) -> Self {
        Self::from(ApiError::from(error))
    }
}

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        let mut response = self.error.into_response();
        if let Some(after) = self.retry_after
            && let Ok(value) = HeaderValue::from_str(&after.to_string())
        {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
        response
    }
}

fn too_many(code: &'static str, message: &str, retry_after: u64) -> Refused {
    Refused {
        error: ApiError::new(StatusCode::TOO_MANY_REQUESTS, code, message.to_owned()),
        retry_after: Some(retry_after),
    }
}

/// What to send: the send API's body, or a raw message (`send_raw`, SMTP).
pub(crate) enum Content {
    Input(Box<SendInput>),
    Raw {
        from: String,
        to: Vec<String>,
        raw: Vec<u8>,
    },
}

/// A message ready to queue.
struct Prepared {
    from_address: String,
    from_domain: String,
    /// Envelope recipients, lowercase, without duplicates.
    recipients: Vec<String>,
    content: Vec<u8>,
}

fn invalid(message: impl Into<String>) -> ApiError {
    ApiError::bad_request(message)
}

/// The envelope recipients of `lists`, lowercase, without duplicates.
fn envelope(lists: &[&[Mailbox]]) -> Vec<String> {
    let mut recipients: Vec<String> = Vec::new();
    for mailbox in lists.iter().flat_map(|l| l.iter()) {
        let address = mailbox.email.to_string().to_ascii_lowercase();
        if !recipients.contains(&address) {
            recipients.push(address);
        }
    }
    recipients
}

/// The structured message composed, or the raw one checked (ADR-0108 §4, §9).
async fn prepare(email: &Email, tenant: Uuid, id: Uuid, content: Content) -> ApiResult<Prepared> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let (from, to, raw) = match content {
        Content::Raw { from, to, raw } => (from, to, Some(raw)),
        Content::Input(input) if input.raw.is_some() => {
            if !input.cc.is_empty()
                || !input.bcc.is_empty()
                || input.reply_to.is_some()
                || input.subject.is_some()
                || input.text.is_some()
                || input.html.is_some()
                || !input.headers.is_empty()
                || !input.attachments.is_empty()
                || input.unsubscribe
            {
                return Err(invalid(
                    "a raw message has only from, to and raw; everything else is in it",
                ));
            }
            let raw = b64
                .decode(input.raw.as_deref().unwrap_or_default().trim())
                .map_err(|_| invalid("raw is not base64"))?;
            let input = *input;
            let from = match input.from {
                AddressInput::Text(text) => text,
                AddressInput::Named(named) => named.address,
            };
            let to = input
                .to
                .list()
                .into_iter()
                .map(|a| match a {
                    AddressInput::Text(text) => text,
                    AddressInput::Named(named) => named.address,
                })
                .collect();
            (from, to, Some(raw))
        }
        Content::Input(input) => return structured(email, tenant, id, *input).await,
    };
    let raw = raw.unwrap_or_default();
    if raw.len() > MAX_MESSAGE_BYTES {
        return Err(too_large(raw.len(), email.config.max_message_bytes));
    }
    let from = mailbox("from", &from)?;
    let from_address = from.email.to_string().to_ascii_lowercase();
    let to = to
        .iter()
        .map(|t| mailbox("recipients", t))
        .collect::<ApiResult<Vec<_>>>()?;
    if to.is_empty() {
        return Err(invalid("recipients needs at least one address"));
    }
    let content = crate::email::raw::prepare(&raw, &from_address, id).map_err(|e| {
        let code = if e.contains("From header") {
            "field_missing"
        } else {
            "email_invalid"
        };
        ApiError::new(StatusCode::BAD_REQUEST, code, e)
    })?;
    Ok(Prepared {
        from_domain: from.email.domain().to_ascii_lowercase(),
        from_address,
        recipients: envelope(&[&to]),
        content,
    })
}

#[allow(clippy::too_many_lines)] // the checks of every field
async fn structured(
    email: &Email,
    tenant: Uuid,
    id: Uuid,
    input: SendInput,
) -> ApiResult<Prepared> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let from = address_mailbox("from", &input.from)?;
    let subject = input.subject.unwrap_or_default();
    if subject.trim().is_empty() || subject.chars().count() > 998 {
        return Err(invalid("subject must have 1–998 characters"));
    }
    if input.text.as_deref().is_none_or(str::is_empty)
        && input.html.as_deref().is_none_or(str::is_empty)
    {
        return Err(invalid("a message needs text or html"));
    }
    if input.attachments.len() > crate::email::MAX_ATTACHMENTS {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "too_many_attachments",
            format!("at most {} attachments", crate::email::MAX_ATTACHMENTS),
        ));
    }
    let headers: Vec<(String, String)> = input.headers.into_iter().collect();
    crate::email::check_headers(&headers)
        .map_err(|r| ApiError::new(StatusCode::BAD_REQUEST, r.code, r.message))?;
    let mut attachments = Vec::with_capacity(input.attachments.len());
    for a in input.attachments {
        let filename = a.filename.trim().to_owned();
        if filename.is_empty() || filename.chars().count() > 255 || filename.contains(['\r', '\n'])
        {
            return Err(invalid("an attachment's filename has 1–255 characters"));
        }
        let inline = match a.disposition.as_deref() {
            None | Some("attachment") => false,
            Some("inline") => true,
            Some(other) => {
                return Err(invalid(format!(
                    "disposition {other:?}: attachment or inline"
                )));
            }
        };
        if inline && a.content_id.as_deref().is_none_or(str::is_empty) {
            return Err(invalid("an inline attachment needs content_id"));
        }
        if a.content_id
            .as_deref()
            .is_some_and(|c| c.len() > 255 || c.contains(['\r', '\n', '<', '>']))
        {
            return Err(invalid(
                "content_id is at most 255 characters without <, > or line breaks",
            ));
        }
        attachments.push(crate::email::OutgoingAttachment {
            content: b64
                .decode(a.content.trim())
                .map_err(|_| invalid(format!("attachment {filename}: content is not base64")))?,
            filename,
            content_type: a
                .kind
                .or(a.content_type)
                .unwrap_or_else(|| "application/octet-stream".into()),
            inline,
            content_id: a.content_id,
        });
    }
    if input.to.is_empty() && input.cc.is_empty() && input.bcc.is_empty() {
        return Err(invalid("to, cc or bcc needs at least one recipient"));
    }
    let mut outgoing = Outgoing {
        to: mailboxes("to", &input.to)?,
        cc: mailboxes("cc", &input.cc)?,
        bcc: mailboxes("bcc", &input.bcc)?,
        reply_to: input
            .reply_to
            .as_ref()
            .map(|r| address_mailbox("reply_to", r))
            .transpose()?,
        subject,
        text: input.text.filter(|t| !t.is_empty()),
        html: input.html.filter(|h| !h.is_empty()),
        headers,
        attachments,
        from,
    };
    let recipients = envelope(&[&outgoing.to, &outgoing.cc, &outgoing.bcc]);
    if input.unsubscribe {
        if recipients.len() != 1 {
            return Err(invalid("unsubscribe needs exactly one recipient"));
        }
        if outgoing
            .headers
            .iter()
            .any(|(n, _)| n.to_ascii_lowercase().starts_with("list-unsubscribe"))
        {
            return Err(invalid(
                "unsubscribe adds List-Unsubscribe itself; leave out your own",
            ));
        }
        let url = email
            .unsubscribe_url(tenant, id, &recipients[0])
            .await
            .map_err(|e| ApiError::internal(&e))?;
        outgoing
            .headers
            .push(("List-Unsubscribe".into(), format!("<{url}>")));
        outgoing.headers.push((
            "List-Unsubscribe-Post".into(),
            "List-Unsubscribe=One-Click".into(),
        ));
    }
    let content = email::compose(&outgoing, id).map_err(invalid)?;
    Ok(Prepared {
        from_address: outgoing.from.email.to_string().to_ascii_lowercase(),
        from_domain: outgoing.from.email.domain().to_ascii_lowercase(),
        recipients,
        content,
    })
}

fn too_large(size: usize, max: usize) -> ApiError {
    ApiError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "too_large",
        format!("the message has {size} bytes; at most {max} are allowed"),
    )
}

/// What the send core answers.
pub(crate) struct Accepted {
    /// `202` for a new message, `200` for a replay of an idempotency key.
    pub replayed: bool,
    pub message: EmailMessage,
    /// Recipients dropped because they are suppressed (the domain's
    /// `drop_suppressed_recipients`, ADR-0117 §6).
    pub suppressed: Vec<String>,
}

/// The `Message-ID` of a message (`<{id simple}@{from domain}>`), Cloudflare's `message_id`.
#[must_use]
pub(crate) fn message_id_header(message: &EmailMessage) -> String {
    format!("<{}@{}>", message.id.simple(), message.from_domain)
}

/// The send core of the HTTPS API, the email binding and SMTP submission: checks From
/// (verified domain, the key's or binding's senders), the recipients (limit, the binding's
/// destinations, the suppression list) and the size, then queues the message within the rate
/// limit, the queue limit and the idempotency window, audited without its content.
#[allow(clippy::too_many_lines)] // one pass of checks in the order of the ADR
pub(crate) async fn submit(
    state: &AppState,
    (tenant, org): (Uuid, Uuid),
    origin: Origin<'_>,
    content: Content,
    (idempotency, request_hash): (Option<String>, Vec<u8>),
) -> Result<Accepted, Refused> {
    let email = state
        .email
        .as_deref()
        .ok_or_else(|| ApiError::unavailable("email sending is not configured ([email])"))?;
    let id = Uuid::now_v7();
    let prepared = prepare(email, tenant, id, content).await?;
    let from_not_allowed = || {
        ApiError::new(
            StatusCode::FORBIDDEN,
            "from_not_allowed",
            format!("this sender may not send from {}", prepared.from_address),
        )
    };
    match origin {
        Origin::Key(key) | Origin::Smtp(key)
            if !permitted(
                &key.allowed_from,
                &prepared.from_address,
                &prepared.from_domain,
            ) =>
        {
            return Err(from_not_allowed().into());
        }
        Origin::Binding { policy, .. } if !policy.sender_allowed(&prepared.from_address) => {
            return Err(from_not_allowed().into());
        }
        _ => {}
    }
    let domain = match email
        .store
        .email_domain(tenant, &prepared.from_domain)
        .await?
    {
        None => {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "domain_not_configured",
                format!(
                    "{} is not a sending domain of this tenant; add it first",
                    prepared.from_domain
                ),
            )
            .into());
        }
        Some(domain) if !domain.verified => {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "domain_not_ready",
                format!(
                    "{} is not verified yet: its DNS records were not all found; no email was \
                     sent, try again after the check passes",
                    prepared.from_domain
                ),
            )
            .into());
        }
        Some(domain) if !domain.enabled => {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "sending_disabled",
                format!("sending is turned off for {}", prepared.from_domain),
            )
            .into());
        }
        Some(domain) => domain,
    };
    if prepared.recipients.len() > email.config.max_recipients {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "too_many_recipients",
            format!(
                "at most {} recipients (to, cc and bcc together)",
                email.config.max_recipients
            ),
        )
        .into());
    }
    if let Origin::Binding { policy, .. } = origin
        && let Some(outside) = prepared
            .recipients
            .iter()
            .find(|r| !policy.destination_allowed(r))
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "destination_not_allowed",
            format!("this binding may not send to {outside}"),
        )
        .into());
    }
    let suppressed = email
        .store
        .suppressed_addresses(tenant, &prepared.from_domain, &prepared.recipients)
        .await?;
    let mut prepared = prepared;
    if !suppressed.is_empty() {
        if domain.drop_suppressed_recipients {
            prepared.recipients.retain(|r| !suppressed.contains(r));
        }
        if !domain.drop_suppressed_recipients || prepared.recipients.is_empty() {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "recipient_suppressed",
                format!(
                    "on the suppression list for {}: {}; remove an entry there to send to the \
                     address again",
                    prepared.from_domain,
                    suppressed.join(", ")
                ),
            )
            .into());
        }
    }
    if prepared.content.len() > email.config.max_message_bytes {
        return Err(too_large(prepared.content.len(), email.config.max_message_bytes).into());
    }
    if let Err(wait) = email.take(tenant) {
        return Err(too_many(
            "rate_limited",
            "the tenant sends faster than its rate limit",
            wait.as_secs().max(1),
        ));
    }
    let now = clock::now();
    let size = i64::try_from(prepared.content.len()).unwrap_or(i64::MAX);
    let (application_id, environment, binding) = match origin {
        Origin::Binding {
            application,
            environment,
            binding,
            ..
        } => (
            Some(application),
            Some(environment.to_owned()),
            Some(binding.to_owned()),
        ),
        Origin::Key(key) | Origin::Smtp(key) => (key.application_id, None, None),
        Origin::Member(_) => (None, None, None),
    };
    // Idempotency keys of bindings are their own: another binding's key never replays.
    let idempotency = match (&origin, idempotency) {
        (Origin::Binding { .. }, Some(k)) => Some(format!(
            "binding:{}/{}/{}:{k}",
            application_id.unwrap_or_default(),
            environment.as_deref().unwrap_or_default(),
            binding.as_deref().unwrap_or_default()
        )),
        (_, k) => k,
    };
    let message = EmailMessage {
        id,
        tenant_id: tenant,
        key_id: origin.key().map(|k| k.id),
        idempotency_key: idempotency,
        request_hash,
        from_address: prepared.from_address,
        from_domain: prepared.from_domain,
        recipients: prepared.recipients,
        size,
        status: MessageStatus::Queued,
        attempts: 0,
        last_error: None,
        next_attempt_at: now,
        created_at: now,
        updated_at: now,
        sent_at: None,
        source: origin.source().to_owned(),
        application_id,
        environment,
        binding,
    };
    let sealed = email
        .seal_content(id, &prepared.content)
        .map_err(|e| ApiError::internal(&e))?;
    // Who sent what to how many, never the content (subject and bodies stay out of the log).
    let details = serde_json::json!({
        "from": message.from_address,
        "recipients": message.recipients.len(),
        "size": size,
        "key": message.key_id,
        "idempotency_key": message.idempotency_key,
        "source": message.source,
        "application_id": message.application_id,
        "environment": message.environment,
        "binding": message.binding,
    });
    let entry = match origin {
        Origin::Member(authed) => audit(
            authed,
            org,
            tenant,
            "email.send",
            format!("email-message:{id}"),
        ),
        _ => AuditEntry::new(None, "email.send", format!("email-message:{id}"))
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
    match result {
        Ok(Enqueued::New) => {
            if !suppressed.is_empty() {
                let events: Vec<_> = suppressed
                    .iter()
                    .map(|r| {
                        crate::store::new_email_event(
                            &message,
                            "suppressed",
                            Some(r.clone()),
                            Some("on the suppression list; dropped".into()),
                        )
                    })
                    .collect();
                if let Err(error) = email.store.record_email_events(&events).await {
                    tracing::error!(%error, message = %message.id, "suppressed events not recorded");
                }
            }
            email.wake();
            Ok(Accepted {
                replayed: false,
                message,
                suppressed,
            })
        }
        Ok(Enqueued::Existing(earlier)) => {
            email.give_back(tenant);
            if earlier.request_hash != message.request_hash {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "idempotency_conflict",
                    "this Idempotency-Key was used for a different request",
                )
                .into());
            }
            Ok(Accepted {
                replayed: true,
                message: *earlier,
                suppressed: Vec::new(),
            })
        }
        Err(StoreError::Rejected(reason)) => {
            email.give_back(tenant);
            Err(too_many("queue_full", reason, 60))
        }
        Err(error) => {
            email.give_back(tenant);
            Err(error.into())
        }
    }
}

/// The error codes of the deprecated `…/email/messages` shapes (ADR-0117 §9): the finer causes
/// of ADR-0117 §3 as ADR-0108 named them.
pub(crate) fn legacy_refusal(mut refused: Refused) -> Refused {
    let error = &mut refused.error;
    error.code = match error.code {
        "too_many_recipients" | "too_many_attachments" | "email_invalid" | "field_missing" => {
            "bad_request"
        }
        code if code.starts_with("header") => "bad_request",
        "domain_not_configured" | "domain_not_ready" | "sending_disabled" => "domain_not_verified",
        code => code,
    };
    if error.code == "bad_request" {
        error.status = StatusCode::BAD_REQUEST;
    }
    refused
}

/// `Deprecation: true` and the successor of a deprecated endpoint (removed in 0.3.0).
pub(crate) fn deprecated(mut response: Response, successor: &str) -> Response {
    let headers = response.headers_mut();
    headers.insert("deprecation", HeaderValue::from_static("true"));
    if let Ok(link) = HeaderValue::from_str(&format!("<{successor}>; rel=\"successor-version\"")) {
        headers.insert(header::LINK, link);
    }
    response
}

/// `202` with the message, or `200` and `Idempotent-Replayed: true` for a replay.
pub(crate) fn accepted_response(accepted: Accepted) -> Response {
    if accepted.replayed {
        let mut response = (StatusCode::OK, Json(message_view(accepted.message))).into_response();
        response
            .headers_mut()
            .insert("idempotent-replayed", HeaderValue::from_static("true"));
        response
    } else {
        (StatusCode::ACCEPTED, Json(message_view(accepted.message))).into_response()
    }
}

/// Deprecated (removed in 0.3.0; use `POST …/email/sending/send` and `…/send_raw`, ADR-0117).
/// Sends a message: checks From, recipients and limits, queues it and answers at once (202);
/// the worker signs it with the domain's DKIM key and hands it to the relay. The delivery status
/// is at `GET …/email/messages/{id}`. With an `Idempotency-Key` header, the same request within
/// 24 hours returns the first message (200, `Idempotent-Replayed: true`) instead of sending again.
/// A raw message (`from`, `to`, `raw`) is sent as it is, completed and signed (ADR-0108 §9).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/email/messages", tag = "email",
    request_body = SendInput,
    params(("tenant" = Uuid, Path),
        ("Idempotency-Key" = Option<String>, Header, description = "1–255 characters; replays return the first message")),
    responses((status = 202, body = EmailMessageView, description = "queued"),
        (status = 200, body = EmailMessageView, description = "replay of an idempotency key"),
        (status = 403, description = "From is not allowed for the key, or the key's tenant differs"),
        (status = 409, description = "the idempotency key was used for a different request"),
        (status = 413, description = "the message is larger than max_message_bytes"),
        (status = 422, description = "From is not on a verified sending domain, or a recipient is suppressed (recipient_suppressed)"),
        (status = 429, description = "rate limit or queue limit reached (Retry-After)")))]
pub async fn send(
    State(state): State<AppStateRef>,
    caller: Caller,
    Path(tenant): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Refused> {
    let org = caller
        .reach(&state, tenant, Permission::ConfigWrite)
        .await?;
    service(&state)?;
    let input: SendInput = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request(format!("invalid request body: {e}")))?;
    let idempotency = idempotency_key(&headers)?;
    let request_hash = digest(&SHA256, &body).as_ref().to_vec();
    let origin = match &caller {
        Caller::Key(key) => Origin::Key(key),
        Caller::Member(authed) => Origin::Member(authed),
    };
    let accepted = submit(
        &state,
        (tenant, org),
        origin,
        Content::Input(Box::new(input)),
        (idempotency, request_hash),
    )
    .await
    .map_err(legacy_refusal)?;
    Ok(deprecated(
        accepted_response(accepted),
        &format!("/api/v1/tenants/{tenant}/email/sending/send"),
    ))
}

/// The answer to SMTP `DATA` (ADR-0108 §10).
pub(crate) async fn submit_smtp(
    state: &AppState,
    message: crate::email::submission::Submitted,
) -> crate::email::submission::Reply {
    use crate::email::submission::Reply;
    let tenant = message.key.tenant_id;
    let org = match state.store.tenant(tenant).await {
        Ok(Some(t)) => t.organization_id,
        _ => return Reply::new(451, "4.3.0", "Temporary failure, try again later"),
    };
    let hash = digest(&SHA256, &message.raw).as_ref().to_vec();
    let result = submit(
        state,
        (tenant, org),
        Origin::Smtp(&message.key),
        Content::Raw {
            from: message.mail_from,
            to: message.recipients,
            raw: message.raw,
        },
        (None, hash),
    )
    .await;
    match result {
        Ok(accepted) => Reply::new(250, "2.0.0", format!("queued as {}", accepted.message.id)),
        Err(refused) => {
            let text = refused.error.message.clone();
            match refused.error.code {
                "rate_limited" => Reply::new(451, "4.7.0", text),
                "queue_full" => Reply::new(452, "4.3.1", text),
                "from_not_allowed" | "domain_not_configured" | "sending_disabled" => {
                    Reply::new(550, "5.7.1", text)
                }
                "domain_not_ready" => Reply::new(451, "4.7.1", text),
                "recipient_suppressed" => Reply::new(550, "5.1.1", text),
                "too_large" => Reply::new(552, "5.3.4", text),
                "too_many_recipients" => Reply::new(452, "4.5.3", text),
                "bad_request" | "email_invalid" | "field_missing" | "too_many_attachments" => {
                    Reply::new(554, "5.6.0", text)
                }
                "unavailable" => Reply::new(451, "4.3.0", text),
                _ => Reply::new(451, "4.3.0", "Temporary failure, try again later"),
            }
        }
    }
}

/// Filters of the message list.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct MessageQuery {
    /// `queued`, `deferred`, `sent` or `failed`.
    #[serde(default)]
    pub status: Option<String>,
    /// Sending domain.
    #[serde(default)]
    pub domain: Option<String>,
    /// One recipient address.
    #[serde(default)]
    pub recipient: Option<String>,
}

/// The tenant's messages, newest first (a sending key sees its own only).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/email/messages", tag = "email",
    params(("tenant" = Uuid, Path), PageQuery, MessageQuery),
    responses((status = 200, body = EmailMessagePage)))]
pub async fn messages(
    State(state): State<AppStateRef>,
    caller: Caller,
    Path(tenant): Path<Uuid>,
    Query(query): Query<PageQuery>,
    Query(filter): Query<MessageQuery>,
) -> ApiResult<Json<EmailMessagePage>> {
    caller.reach(&state, tenant, Permission::ConfigRead).await?;
    let email = service(&state)?;
    let (offset, limit) = query.range();
    if let Some(status) = &filter.status
        && !["queued", "deferred", "sent", "failed"].contains(&status.as_str())
    {
        return Err(ApiError::bad_request(
            "status is queued, deferred, sent or failed",
        ));
    }
    let filter = MessageFilter {
        key: caller.key().map(|k| k.id),
        binding: None,
        status: filter.status,
        domain: filter.domain.map(|d| d.trim().to_ascii_lowercase()),
        recipient: filter.recipient.map(|r| r.trim().to_ascii_lowercase()),
    };
    let (list, total) = email
        .store
        .email_messages(tenant, &filter, offset, limit)
        .await?;
    Ok(Json(EmailMessagePage {
        messages: list.into_iter().map(message_view).collect(),
        total,
    }))
}

/// A message's delivery status (a sending key sees its own only).
/// `id` is the message's UUID or its `Message-ID` (`<…@domain>`, Cloudflare's `message_id`).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/email/messages/{id}", tag = "email",
    params(("tenant" = Uuid, Path), ("id" = String, Path)),
    responses((status = 200, body = EmailMessageView)))]
pub async fn message(
    State(state): State<AppStateRef>,
    caller: Caller,
    Path((tenant, id)): Path<(Uuid, String)>,
) -> ApiResult<Json<EmailMessageView>> {
    caller.reach(&state, tenant, Permission::ConfigRead).await?;
    let id = message_uuid(&id).ok_or_else(ApiError::not_found)?;
    let email = service(&state)?;
    let found = email
        .store
        .email_message(tenant, id)
        .await?
        .filter(|m| caller.key().is_none_or(|k| m.key_id == Some(k.id)))
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(message_view(found)))
}

/// The UUID of a message from its UUID or its `Message-ID`.
pub(crate) fn message_uuid(text: &str) -> Option<Uuid> {
    let text = text.trim();
    let local = text
        .strip_prefix('<')
        .and_then(|t| t.strip_suffix('>'))
        .unwrap_or(text);
    let local = local.split_once('@').map_or(local, |(l, _)| l);
    Uuid::try_parse(local).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_are_found_by_uuid_or_message_id() {
        let id = Uuid::now_v7();
        assert_eq!(message_uuid(&id.to_string()), Some(id));
        assert_eq!(
            message_uuid(&format!("<{}@example.com>", id.simple())),
            Some(id)
        );
        assert_eq!(message_uuid("<nope@example.com>"), None);
    }

    #[test]
    fn addresses_are_strings_or_objects() {
        let input: SendInput = serde_json::from_value(serde_json::json!({
            "from": {"address": "a@example.com", "name": "Shop"},
            "to": ["b@x.test", {"email": "c@x.test", "name": "C"}],
            "cc": "d@x.test",
            "reply_to": "Help <h@example.com>",
            "subject": "s", "text": "t",
            "attachments": [{"content": "AA==", "filename": "a.bin", "type": "image/png",
                "disposition": "inline", "content_id": "logo"}]
        }))
        .unwrap();
        assert_eq!(
            address_mailbox("from", &input.from).unwrap().to_string(),
            "Shop <a@example.com>"
        );
        assert_eq!(mailboxes("to", &input.to).unwrap().len(), 2);
        assert_eq!(mailboxes("cc", &input.cc).unwrap().len(), 1);
        assert_eq!(input.attachments[0].kind.as_deref(), Some("image/png"));
    }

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
