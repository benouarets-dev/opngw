//! After sending (ADR-0108 addendum §11, §12): the suppression list, delivery events with their
//! metrics, signed webhooks, and the public one-click unsubscribe endpoint.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::email::Caller;
use super::realms::PageQuery;
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::clock;
use crate::domain::Permission;
use crate::email::Email;
use crate::store::{
    EMAIL_EVENT_TYPES, EmailEvent, EmailWebhook, EventQuery, PutSuppression, SUPPRESSION_REASONS,
    StoreError, Suppression, SuppressionFilter, SuppressionScope,
};

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/email/suppressions",
            get(suppressions)
                .post(add_suppression)
                .layer(axum::middleware::map_response(deprecated)),
        )
        .route(
            "/tenants/{tenant}/email/suppressions/{address}",
            delete(remove_suppression).layer(axum::middleware::map_response(deprecated)),
        )
        .route("/tenants/{tenant}/email/events", get(events))
        .route(
            "/tenants/{tenant}/email/messages/{id}/events",
            get(message_events),
        )
        .route("/tenants/{tenant}/email/metrics", get(metrics))
        .route(
            "/tenants/{tenant}/email/webhooks",
            get(webhooks).post(create_webhook),
        )
        .route(
            "/tenants/{tenant}/email/webhooks/{id}",
            delete(delete_webhook),
        )
        .route(
            "/tenants/{tenant}/email/webhooks/{id}/test",
            post(test_webhook),
        )
}

/// The per-address suppression API is deprecated (ADR-0117 §9, removed in 0.3.0).
async fn deprecated(response: axum::response::Response) -> axum::response::Response {
    super::email::deprecated(
        response,
        "/api/v1/tenants/{tenant}/email/sending/suppressions",
    )
}

/// Without a credential: one-click unsubscribe (RFC 8058).
pub(super) fn public_routes() -> Router<AppStateRef> {
    Router::new().route(
        "/email/unsubscribe",
        get(unsubscribe_state).post(unsubscribe),
    )
}

fn service(state: &AppStateRef) -> ApiResult<&Email> {
    state
        .email
        .as_deref()
        .ok_or_else(|| ApiError::unavailable("email sending is not configured ([email])"))
}

async fn member(
    state: &AppStateRef,
    authed: &Authed,
    tenant: Uuid,
    permission: Permission,
) -> ApiResult<Uuid> {
    let (org, scope) = tenant_scope(state, authed, tenant).await?;
    authed.require(permission, scope)?;
    Ok(org)
}

// -------------------------------------------------------------------------------- suppressions

/// An address mail no longer goes to (deprecated shape; `…/email/sending/suppressions` has
/// Cloudflare's, ADR-0117 §6).
#[derive(Debug, Serialize, ToSchema)]
pub struct SuppressionView {
    pub id: Uuid,
    pub address: String,
    /// `account` or `sending_domain`.
    pub scope_type: &'static str,
    /// The sending domain of a `sending_domain` entry.
    pub scope_value: Option<String>,
    /// `manual`, `complaint`, `hard_bounce`, `soft_bounce` or `policy`.
    pub reason: String,
    /// The note of a manual entry, else the delivery diagnostic.
    pub detail: Option<String>,
    /// The message whose bounce, complaint or unsubscribe caused it.
    pub message_id: Option<Uuid>,
    pub created_at: String,
    /// When the address is no longer suppressed; `null` = never (a soft bounce lasts 24 hours,
    /// a hard bounce other than an unknown mailbox or domain 7 days; ADR-0123 §6).
    pub expires_at: Option<String>,
}

/// A page of the suppression list, newest first.
#[derive(Debug, Serialize, ToSchema)]
pub struct SuppressionPage {
    pub suppressions: Vec<SuppressionView>,
    pub total: i64,
}

fn suppression_view(s: Suppression) -> SuppressionView {
    let (scope_type, value) = s.scope.parts();
    SuppressionView {
        id: s.id,
        scope_value: (!value.is_empty()).then(|| value.to_owned()),
        scope_type,
        address: s.address,
        reason: s.reason,
        detail: s.note.or(s.detail),
        message_id: s.message_id,
        created_at: clock::format(s.created_at),
        expires_at: s.expires_at.map(clock::format),
    }
}

/// Filters of the suppression list.
#[derive(Debug, Deserialize, IntoParams)]
pub struct SuppressionQuery {
    /// Part of the address.
    #[serde(default)]
    pub q: Option<String>,
    /// One reason.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Deprecated (removed in 0.3.0; use `GET …/email/sending/suppressions`): the tenant's
/// suppression list, every scope.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/email/suppressions", tag = "email",
    params(("tenant" = Uuid, Path), PageQuery, SuppressionQuery),
    responses((status = 200, body = SuppressionPage)))]
pub async fn suppressions(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(page): Query<PageQuery>,
    Query(query): Query<SuppressionQuery>,
) -> ApiResult<Json<SuppressionPage>> {
    member(&state, &authed, tenant, Permission::ConfigRead).await?;
    let email = service(&state)?;
    if let Some(reason) = &query.reason
        && !SUPPRESSION_REASONS.contains(&reason.as_str())
    {
        return Err(ApiError::bad_request(format!(
            "reason is one of {}",
            SUPPRESSION_REASONS.join(", ")
        )));
    }
    let (offset, limit) = page.range();
    let filter = SuppressionFilter {
        contains: query
            .q
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_owned),
        reason: query.reason.clone(),
        ..SuppressionFilter::default()
    };
    let (list, total) = email
        .store
        .email_suppressions(tenant, &filter, offset, limit)
        .await?;
    Ok(Json(SuppressionPage {
        suppressions: list.into_iter().map(suppression_view).collect(),
        total,
    }))
}

/// An address to suppress by hand.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SuppressionInput {
    pub address: String,
    /// Why, for people (at most 200 characters).
    #[serde(default)]
    pub detail: Option<String>,
}

fn address(text: &str) -> ApiResult<String> {
    let address = text.trim().to_ascii_lowercase();
    if opngw_core::manifest::is_email_address(&address) {
        Ok(address)
    } else {
        Err(ApiError::bad_request(format!("{text:?} is not an address")))
    }
}

/// Deprecated (removed in 0.3.0; use `POST …/email/sending/suppressions`): adds an address to
/// the suppression list (a `manual` `account` entry).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/email/suppressions", tag = "email",
    request_body = SuppressionInput, params(("tenant" = Uuid, Path)),
    responses((status = 201, body = SuppressionView),
        (status = 409, description = "the address is on the list already")))]
pub async fn add_suppression(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<SuppressionInput>,
) -> ApiResult<(StatusCode, Json<SuppressionView>)> {
    let org = member(&state, &authed, tenant, Permission::ConfigWrite).await?;
    let email = service(&state)?;
    let address = address(&input.address)?;
    let detail = input
        .detail
        .map(|d| d.trim().to_owned())
        .filter(|d| !d.is_empty());
    if detail.as_ref().is_some_and(|d| d.chars().count() > 200) {
        return Err(ApiError::bad_request("detail has at most 200 characters"));
    }
    let now = clock::now();
    let suppression = Suppression {
        id: Uuid::now_v7(),
        tenant_id: tenant,
        address: address.clone(),
        scope: SuppressionScope::Account,
        reason: "manual".into(),
        note: detail,
        detail: None,
        message_id: None,
        created_at: now,
        updated_at: now,
        expires_at: None,
    };
    let existing = SuppressionFilter {
        email: Some(address.clone()),
        scope_type: Some("account".into()),
        ..SuppressionFilter::default()
    };
    if email
        .store
        .email_suppressions(tenant, &existing, 0, 1)
        .await?
        .1
        > 0
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "conflict",
            format!("{address} is on the suppression list already"),
        ));
    }
    let entry = audit(
        &authed,
        org,
        tenant,
        "email.suppression.add",
        format!("email-suppression:{}", suppression.id),
    )
    .after(serde_json::json!({ "email": address, "scope": "account", "reason": "manual" }));
    match email
        .store
        .put_suppression(&suppression, Some(entry))
        .await?
    {
        PutSuppression::Created(s) | PutSuppression::Replaced(s) => {
            Ok((StatusCode::CREATED, Json(suppression_view(s))))
        }
        PutSuppression::ReadOnly(_) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "conflict",
            format!("{address} is on the suppression list already"),
        )),
    }
}

/// Deprecated (removed in 0.3.0; use `DELETE …/email/sending/suppressions/{id}`): removes every
/// mutable entry of an address: mail goes to it again.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/email/suppressions/{address}",
    tag = "email", params(("tenant" = Uuid, Path), ("address" = String, Path)),
    responses((status = 204)))]
pub async fn remove_suppression(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, text)): Path<(Uuid, String)>,
) -> ApiResult<StatusCode> {
    let org = member(&state, &authed, tenant, Permission::ConfigWrite).await?;
    let email = service(&state)?;
    let address = address(&text)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "email.suppression.remove",
        format!("email-suppression:{address}"),
    );
    email
        .store
        .remove_suppression(tenant, &address, entry)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------------------------- events

/// Something that happened to a message.
#[derive(Debug, Serialize, ToSchema)]
pub struct EmailEventView {
    pub id: Uuid,
    pub message_id: Uuid,
    /// `queued`, `sent`, `deferred`, `failed`, `delivered`, `bounced`, `complained`,
    /// `suppressed` or `unsubscribed`.
    #[serde(rename = "type")]
    pub kind: String,
    pub recipient: Option<String>,
    /// Status code and diagnostic (never content).
    pub detail: Option<String>,
    /// The sending domain.
    pub domain: String,
    pub application_id: Option<Uuid>,
    pub created_at: String,
}

/// A page of events, newest first.
#[derive(Debug, Serialize, ToSchema)]
pub struct EmailEventPage {
    pub events: Vec<EmailEventView>,
    pub total: i64,
}

pub(crate) fn event_view(e: EmailEvent) -> EmailEventView {
    EmailEventView {
        id: e.id,
        message_id: e.message_id,
        kind: e.kind,
        recipient: e.recipient,
        detail: e.detail,
        domain: e.from_domain,
        application_id: e.application_id,
        created_at: clock::format(e.created_at),
    }
}

/// Filters of the event list.
#[derive(Debug, Deserialize, IntoParams)]
pub struct EventFilter {
    /// One event type.
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
    /// One message.
    #[serde(default)]
    pub message: Option<Uuid>,
    /// One recipient address.
    #[serde(default)]
    pub recipient: Option<String>,
    /// One sending domain.
    #[serde(default)]
    pub domain: Option<String>,
    /// RFC 3339, inclusive.
    #[serde(default)]
    pub since: Option<String>,
    /// RFC 3339, exclusive.
    #[serde(default)]
    pub until: Option<String>,
}

fn instant(field: &str, text: Option<&str>) -> ApiResult<Option<time::OffsetDateTime>> {
    text.map(|t| {
        time::OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339)
            .map_err(|_| ApiError::bad_request(format!("{field} is an RFC 3339 time")))
    })
    .transpose()
}

/// The tenant's delivery events, newest first.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/email/events", tag = "email",
    params(("tenant" = Uuid, Path), PageQuery, EventFilter),
    responses((status = 200, body = EmailEventPage)))]
pub async fn events(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(page): Query<PageQuery>,
    Query(filter): Query<EventFilter>,
) -> ApiResult<Json<EmailEventPage>> {
    member(&state, &authed, tenant, Permission::ConfigRead).await?;
    let email = service(&state)?;
    if let Some(kind) = &filter.kind
        && !EMAIL_EVENT_TYPES.contains(&kind.as_str())
    {
        return Err(ApiError::bad_request(format!(
            "type is one of {}",
            EMAIL_EVENT_TYPES.join(", ")
        )));
    }
    let query = EventQuery {
        kind: filter.kind,
        message: filter.message,
        recipient: filter.recipient.map(|r| r.trim().to_ascii_lowercase()),
        domain: filter.domain.map(|d| d.trim().to_ascii_lowercase()),
        since: instant("since", filter.since.as_deref())?,
        until: instant("until", filter.until.as_deref())?,
    };
    let (offset, limit) = page.range();
    let (list, total) = email
        .store
        .email_events(tenant, &query, offset, limit)
        .await?;
    Ok(Json(EmailEventPage {
        events: list.into_iter().map(event_view).collect(),
        total,
    }))
}

/// The events of one message, newest first (a sending key sees its own messages only).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/email/messages/{id}/events", tag = "email",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), PageQuery),
    responses((status = 200, body = EmailEventPage)))]
pub async fn message_events(
    State(state): State<AppStateRef>,
    caller: Caller,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Query(page): Query<PageQuery>,
) -> ApiResult<Json<EmailEventPage>> {
    caller.reach(&state, tenant, Permission::ConfigRead).await?;
    let email = service(&state)?;
    let message = email
        .store
        .email_message(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if let Caller::Key(key) = &caller
        && message.key_id != Some(key.id)
    {
        return Err(ApiError::not_found());
    }
    let (offset, limit) = page.range();
    let query = EventQuery {
        message: Some(id),
        ..EventQuery::default()
    };
    let (list, total) = email
        .store
        .email_events(tenant, &query, offset, limit)
        .await?;
    Ok(Json(EmailEventPage {
        events: list.into_iter().map(event_view).collect(),
        total,
    }))
}

/// The time span of the metrics.
#[derive(Debug, Deserialize, IntoParams)]
pub struct MetricsQuery {
    /// 1–90 days back from today (default 7).
    #[serde(default)]
    pub days: Option<i64>,
    /// One sending domain.
    #[serde(default)]
    pub domain: Option<String>,
}

/// One day of one sending domain.
#[derive(Debug, Default, Serialize, ToSchema)]
pub struct EmailMetricsDay {
    /// `YYYY-MM-DD` (UTC).
    pub day: String,
    pub domain: String,
    pub queued: i64,
    pub sent: i64,
    pub deferred: i64,
    pub failed: i64,
    pub delivered: i64,
    pub bounced: i64,
    pub complained: i64,
    pub suppressed: i64,
    pub unsubscribed: i64,
    /// Bounced per sent (0 when nothing was sent).
    pub bounce_rate: f64,
    /// Complained per sent.
    pub complaint_rate: f64,
}

/// Delivery metrics per day and sending domain.
#[derive(Debug, Serialize, ToSchema)]
pub struct EmailMetrics {
    pub days: Vec<EmailMetricsDay>,
    /// The whole span, per domain (`day` is empty).
    pub totals: Vec<EmailMetricsDay>,
}

fn add(day: &mut EmailMetricsDay, kind: &str, count: i64) {
    match kind {
        "queued" => day.queued += count,
        "sent" => day.sent += count,
        "deferred" => day.deferred += count,
        "failed" => day.failed += count,
        "delivered" => day.delivered += count,
        "bounced" => day.bounced += count,
        "complained" => day.complained += count,
        "suppressed" => day.suppressed += count,
        "unsubscribed" => day.unsubscribed += count,
        _ => {}
    }
}

#[allow(clippy::cast_precision_loss)]
fn rates(day: &mut EmailMetricsDay) {
    if day.sent > 0 {
        day.bounce_rate = day.bounced as f64 / day.sent as f64;
        day.complaint_rate = day.complained as f64 / day.sent as f64;
    }
}

/// Sent, delivered, bounced, complained … per day and sending domain, with the bounce and
/// complaint rates.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/email/metrics", tag = "email",
    params(("tenant" = Uuid, Path), MetricsQuery),
    responses((status = 200, body = EmailMetrics)))]
pub async fn metrics(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<MetricsQuery>,
) -> ApiResult<Json<EmailMetrics>> {
    member(&state, &authed, tenant, Permission::ConfigRead).await?;
    let email = service(&state)?;
    let days = query.days.unwrap_or(7);
    if !(1..=90).contains(&days) {
        return Err(ApiError::bad_request("days is between 1 and 90"));
    }
    let today = clock::now().replace_time(time::Time::MIDNIGHT);
    let since = today - time::Duration::days(days - 1);
    let domain = query.domain.map(|d| d.trim().to_ascii_lowercase());
    let counts = email
        .store
        .email_event_counts(tenant, since, domain.as_deref())
        .await?;
    let mut out: Vec<EmailMetricsDay> = Vec::new();
    let mut totals: Vec<EmailMetricsDay> = Vec::new();
    for c in counts {
        let at = if let Some(at) = out
            .iter()
            .position(|d| d.day == c.day && d.domain == c.domain)
        {
            at
        } else {
            out.push(EmailMetricsDay {
                day: c.day.clone(),
                domain: c.domain.clone(),
                ..EmailMetricsDay::default()
            });
            out.len() - 1
        };
        add(&mut out[at], &c.kind, c.count);
        let at = if let Some(at) = totals.iter().position(|d| d.domain == c.domain) {
            at
        } else {
            totals.push(EmailMetricsDay {
                domain: c.domain.clone(),
                ..EmailMetricsDay::default()
            });
            totals.len() - 1
        };
        add(&mut totals[at], &c.kind, c.count);
    }
    out.iter_mut().chain(totals.iter_mut()).for_each(rates);
    Ok(Json(EmailMetrics { days: out, totals }))
}

// ----------------------------------------------------------------------------------- webhooks

/// A webhook for delivery events (without its secret).
#[derive(Debug, Serialize, ToSchema)]
pub struct EmailWebhookView {
    pub id: Uuid,
    pub url: String,
    /// Event types it receives.
    pub events: Vec<String>,
    /// Only events of this application's messages.
    pub application_id: Option<Uuid>,
    pub description: Option<String>,
    pub created_at: String,
    pub last_success_at: Option<String>,
    pub last_error: Option<String>,
    pub last_error_at: Option<String>,
}

/// The tenant's webhooks.
#[derive(Debug, Serialize, ToSchema)]
pub struct EmailWebhookList {
    pub webhooks: Vec<EmailWebhookView>,
}

/// A webhook to create.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EmailWebhookInput {
    /// `https://…` (`http://` only to localhost).
    pub url: String,
    /// Event types (default all).
    #[serde(default)]
    pub events: Option<Vec<String>>,
    /// Only events of this application's messages.
    #[serde(default)]
    pub application_id: Option<Uuid>,
    /// At most 200 characters.
    #[serde(default)]
    pub description: Option<String>,
}

/// A created webhook with its signing secret (shown only now).
#[derive(Serialize, ToSchema)]
pub struct CreatedEmailWebhook {
    #[serde(flatten)]
    pub webhook: EmailWebhookView,
    /// `opngw_whsec_…`: verify `x-opngw-signature` (`t=<unix>,v1=<hex HMAC-SHA-256 over
    /// "<t>.<body>">`) with it.
    pub secret: String,
}

impl std::fmt::Debug for CreatedEmailWebhook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreatedEmailWebhook")
            .field("webhook", &self.webhook)
            .finish_non_exhaustive()
    }
}

fn webhook_view(w: EmailWebhook) -> EmailWebhookView {
    EmailWebhookView {
        id: w.id,
        url: w.url,
        events: w.events,
        application_id: w.application_id,
        description: w.description,
        created_at: clock::format(w.created_at),
        last_success_at: w.last_success_at.map(clock::format),
        last_error: w.last_error,
        last_error_at: w.last_error_at.map(clock::format),
    }
}

/// The tenant's webhooks for delivery events.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/email/webhooks", tag = "email",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = EmailWebhookList)))]
pub async fn webhooks(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<EmailWebhookList>> {
    member(&state, &authed, tenant, Permission::ConfigRead).await?;
    let email = service(&state)?;
    let list = email.store.email_webhooks(tenant).await?;
    Ok(Json(EmailWebhookList {
        webhooks: list.into_iter().map(webhook_view).collect(),
    }))
}

/// Creates a webhook; the signing secret is not shown again.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/email/webhooks", tag = "email",
    request_body = EmailWebhookInput, params(("tenant" = Uuid, Path)),
    responses((status = 201, body = CreatedEmailWebhook),
        (status = 429, description = "the tenant has 10 webhooks")))]
pub async fn create_webhook(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<EmailWebhookInput>,
) -> ApiResult<(StatusCode, Json<CreatedEmailWebhook>)> {
    let org = member(&state, &authed, tenant, Permission::ConfigWrite).await?;
    let email = service(&state)?;
    let url = input.url.trim().to_owned();
    if url.len() > 2048 {
        return Err(ApiError::bad_request("url has at most 2048 characters"));
    }
    crate::sso::oidc::check_url(&url).map_err(ApiError::bad_request)?;
    let events = match input.events {
        None => EMAIL_EVENT_TYPES.iter().map(|&t| t.to_owned()).collect(),
        Some(list) => {
            let mut out: Vec<String> = Vec::new();
            for kind in list {
                if !EMAIL_EVENT_TYPES.contains(&kind.as_str()) {
                    return Err(ApiError::bad_request(format!(
                        "{kind:?} is not an event type ({})",
                        EMAIL_EVENT_TYPES.join(", ")
                    )));
                }
                if !out.contains(&kind) {
                    out.push(kind);
                }
            }
            if out.is_empty() {
                return Err(ApiError::bad_request("events lists at least one type"));
            }
            out
        }
    };
    let description = input
        .description
        .map(|d| d.trim().to_owned())
        .filter(|d| !d.is_empty());
    if description
        .as_ref()
        .is_some_and(|d| d.chars().count() > 200)
    {
        return Err(ApiError::bad_request(
            "description has at most 200 characters",
        ));
    }
    let secret = crate::export::new_webhook_secret().map_err(|e| ApiError::internal(&e))?;
    let id = Uuid::now_v7();
    let sealed_secret = email
        .seal_webhook_secret(id, secret.as_bytes())
        .map_err(|e| ApiError::internal(&e))?;
    let webhook = EmailWebhook {
        id,
        tenant_id: tenant,
        url,
        events,
        application_id: input.application_id,
        description,
        sealed_secret,
        created_at: clock::now(),
        last_success_at: None,
        last_error: None,
        last_error_at: None,
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "email.webhook.create",
        format!("email-webhook:{id}"),
    )
    .after(serde_json::json!({ "url": webhook.url, "events": webhook.events }));
    match email.store.create_email_webhook(&webhook, entry).await {
        Ok(()) => {}
        Err(StoreError::Rejected(reason)) => {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "limit_reached",
                reason,
            ));
        }
        Err(error) => return Err(error.into()),
    }
    Ok((
        StatusCode::CREATED,
        Json(CreatedEmailWebhook {
            webhook: webhook_view(webhook),
            secret,
        }),
    ))
}

/// Deletes a webhook and its pending deliveries.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/email/webhooks/{id}", tag = "email",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)), responses((status = 204)))]
pub async fn delete_webhook(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let org = member(&state, &authed, tenant, Permission::ConfigWrite).await?;
    let email = service(&state)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "email.webhook.delete",
        format!("email-webhook:{id}"),
    );
    email.store.delete_email_webhook(tenant, id, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The outcome of a test delivery.
#[derive(Debug, Serialize, ToSchema)]
pub struct WebhookTest {
    pub ok: bool,
    pub error: Option<String>,
}

/// Sends a signed test event (`type: test`) to a webhook at once.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/email/webhooks/{id}/test", tag = "email",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = WebhookTest)))]
pub async fn test_webhook(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<WebhookTest>> {
    member(&state, &authed, tenant, Permission::ConfigWrite).await?;
    let email = service(&state)?;
    let webhook = email
        .store
        .email_webhook(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let result = email.test_webhook(&webhook).await;
    Ok(Json(WebhookTest {
        ok: result.is_ok(),
        error: result.err(),
    }))
}

// -------------------------------------------------------------------------------- unsubscribe

/// The token of an unsubscribe link.
#[derive(Debug, Deserialize, IntoParams)]
pub struct UnsubscribeQuery {
    pub token: String,
}

/// What an unsubscribe link does.
#[derive(Debug, Serialize, ToSchema)]
pub struct UnsubscribeView {
    pub address: String,
    /// Whether the address is on the suppression list now.
    pub unsubscribed: bool,
}

/// What an unsubscribe link would do; changes nothing (link scanners open it).
#[utoipa::path(get, path = "/api/v1/email/unsubscribe", tag = "email",
    params(UnsubscribeQuery),
    responses((status = 200, body = UnsubscribeView), (status = 404, description = "invalid link")))]
pub async fn unsubscribe_state(
    State(state): State<AppStateRef>,
    Query(query): Query<UnsubscribeQuery>,
) -> ApiResult<Json<UnsubscribeView>> {
    let email = service(&state)?;
    let what = email
        .open_unsubscribe(&query.token)
        .await
        .map_err(|e| ApiError::internal(&e))?
        .ok_or_else(ApiError::not_found)?;
    let found = email
        .store
        .suppressed_addresses(what.tenant, "", std::slice::from_ref(&what.address))
        .await?;
    Ok(Json(UnsubscribeView {
        unsubscribed: !found.is_empty(),
        address: what.address,
    }))
}

/// One-click unsubscribe (RFC 8058): the mail client posts `List-Unsubscribe=One-Click`; any
/// body is accepted. The address is suppressed for the tenant (a `manual` `account` entry with
/// the note `one-click unsubscribe`, ADR-0117 §6).
#[utoipa::path(post, path = "/api/v1/email/unsubscribe", tag = "email",
    params(UnsubscribeQuery),
    responses((status = 200, body = UnsubscribeView), (status = 404, description = "invalid link")))]
pub async fn unsubscribe(
    State(state): State<AppStateRef>,
    Query(query): Query<UnsubscribeQuery>,
) -> ApiResult<Json<UnsubscribeView>> {
    let email = service(&state)?;
    let what = email
        .open_unsubscribe(&query.token)
        .await
        .map_err(|e| ApiError::internal(&e))?
        .ok_or_else(ApiError::not_found)?;
    let tenant = state
        .store
        .tenant(what.tenant)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let entry = AuditEntry::new(
        None,
        "email.suppression.add",
        format!("email-suppression:{}", what.address),
    )
    .org(tenant.organization_id)
    .tenant(what.tenant)
    .after(
        serde_json::json!({ "reason": "manual", "note": "one-click unsubscribe",
        "message": what.message }),
    );
    let now = clock::now();
    let added = email
        .store
        .add_suppression(
            &Suppression {
                id: Uuid::now_v7(),
                tenant_id: what.tenant,
                address: what.address.clone(),
                scope: SuppressionScope::Account,
                reason: "manual".into(),
                note: Some("one-click unsubscribe".into()),
                detail: None,
                message_id: Some(what.message),
                created_at: now,
                updated_at: now,
                expires_at: None,
            },
            Some(entry),
        )
        .await?;
    if added
        && let Some(message) = email.store.email_message_by_id(what.message).await?
        && message.tenant_id == what.tenant
    {
        let event = crate::store::new_email_event(
            &message,
            "unsubscribed",
            Some(what.address.clone()),
            None,
        );
        email.store.record_email_events(&[event]).await?;
        email.wake();
    }
    Ok(Json(UnsubscribeView {
        address: what.address,
        unsubscribed: true,
    }))
}
