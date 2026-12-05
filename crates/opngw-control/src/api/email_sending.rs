//! Email sending with Cloudflare Email Service's API (ADR-0117): `send` and `send_raw` under
//! `/tenants/{tenant}/email/sending`, Cloudflare's envelope (`success`, `errors`, `messages`,
//! `result`) with its numeric error codes, and the suppression list with ids, scopes, notes,
//! `PATCH` and bulk import. A Cloudflare *account* is an opngw *tenant*.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use bytes::Bytes;
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::email::{
    Accepted, Caller, Content, Origin, Refused, SendInput, idempotency_key, message_id_header,
    submit,
};
use super::{ApiError, AppStateRef, Authed};
use crate::clock;
use crate::domain::Permission;
use crate::email::Email;
use crate::store::{
    PutSuppression, SUPPRESSION_REASONS, StoreError, Suppression, SuppressionFilter,
    SuppressionPatch, SuppressionScope,
};

/// Request body limit of the send calls (base64 and JSON escaping make them larger).
const BODY_LIMIT: usize = 2 * crate::email::MAX_MESSAGE_BYTES;
/// Suppressions per page by default and at most.
const PER_PAGE: i64 = 100;
const MAX_PER_PAGE: i64 = 1000;
/// Items per bulk import, and imports per tenant and minute.
const MAX_IMPORT: usize = 1000;
const IMPORTS_PER_MINUTE: usize = 10;
/// Characters of a note.
const MAX_NOTE: usize = 1000;

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/email/sending/send",
            post(send).layer(DefaultBodyLimit::max(BODY_LIMIT)),
        )
        .route(
            "/tenants/{tenant}/email/sending/send_raw",
            post(send_raw).layer(DefaultBodyLimit::max(BODY_LIMIT)),
        )
        .route(
            "/tenants/{tenant}/email/sending/suppressions",
            get(suppressions).post(create_suppression),
        )
        .route(
            "/tenants/{tenant}/email/sending/suppressions/bulk",
            post(import_suppressions),
        )
        .route(
            "/tenants/{tenant}/email/sending/suppressions/{id}",
            get(suppression)
                .patch(update_suppression)
                .delete(delete_suppression),
        )
}

// ------------------------------------------------------------------------------------- errors

/// A cause of ADR-0117 §3: HTTP status, Cloudflare's numeric code and message, and the Workers
/// binding's `Error.code`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cause {
    pub status: StatusCode,
    pub code: u32,
    pub message: &'static str,
    pub binding: &'static str,
}

const fn cause(status: u16, code: u32, message: &'static str, binding: &'static str) -> Cause {
    let Ok(status) = StatusCode::from_u16(status) else {
        panic!("status")
    };
    Cause {
        status,
        code,
        message,
        binding,
    }
}

const SCHEMA: &str = "email.sending.error.invalid_request_schema";
const FORBIDDEN: &str = "email.sending.error.authentication.forbidden";

/// The cause of an error of the send core or of these calls (ADR-0117 §3).
pub(crate) fn cause_of(error: &ApiError) -> Cause {
    match error.code {
        "too_many_recipients" => cause(400, 10001, SCHEMA, "E_TOO_MANY_RECIPIENTS"),
        "too_many_attachments" => cause(400, 10001, SCHEMA, "E_TOO_MANY_ATTACHMENTS"),
        "header_not_allowed" => cause(400, 10001, SCHEMA, "E_HEADER_NOT_ALLOWED"),
        "header_use_api_field" => cause(400, 10001, SCHEMA, "E_HEADER_USE_API_FIELD"),
        "header_value_invalid" => cause(400, 10001, SCHEMA, "E_HEADER_VALUE_INVALID"),
        "header_value_too_long" => cause(400, 10001, SCHEMA, "E_HEADER_VALUE_TOO_LONG"),
        "header_name_invalid" => cause(400, 10001, SCHEMA, "E_HEADER_NAME_INVALID"),
        "headers_too_large" => cause(400, 10001, SCHEMA, "E_HEADERS_TOO_LARGE"),
        "headers_too_many" => cause(400, 10001, SCHEMA, "E_HEADERS_TOO_MANY"),
        // Cloudflare's code words of the suppression API, as the message.
        "invalid_scope_value" => cause(400, 10001, "invalid_scope_value", "E_VALIDATION_ERROR"),
        "scope_value_requires_type" => cause(
            400,
            10001,
            "scope_value_requires_type",
            "E_VALIDATION_ERROR",
        ),
        "scope_immutable" => cause(400, 10001, "scope_immutable", "E_VALIDATION_ERROR"),
        "idempotency_conflict" => cause(409, 10001, SCHEMA, "E_VALIDATION_ERROR"),
        "too_large" => cause(
            400,
            10200,
            "email.sending.error.email.too_big",
            "E_CONTENT_TOO_LARGE",
        ),
        "email_invalid" => cause(
            400,
            10202,
            "email.sending.error.email.invalid",
            "E_VALIDATION_ERROR",
        ),
        "field_missing" => cause(
            400,
            10202,
            "email.sending.error.email.invalid",
            "E_FIELD_MISSING",
        ),
        "recipient_suppressed" => cause(
            400,
            10205,
            "email.sending.error.email.recipient_suppressed",
            "E_RECIPIENT_SUPPRESSED",
        ),
        "unauthorized" => cause(
            401,
            10101,
            "email.sending.error.authentication.unauthorized",
            "E_INTERNAL_SERVER_ERROR",
        ),
        "from_not_allowed" => cause(403, 10102, FORBIDDEN, "E_SENDER_NOT_VERIFIED"),
        "destination_not_allowed" => cause(403, 10102, FORBIDDEN, "E_RECIPIENT_NOT_ALLOWED"),
        "forbidden" | "key_scope" => cause(403, 10102, FORBIDDEN, "E_INTERNAL_SERVER_ERROR"),
        "read_only" => cause(403, 10102, "read_only", "E_VALIDATION_ERROR"),
        "unavailable" => cause(
            403,
            10105,
            "email.sending.error.authentication.not_entitled",
            "E_SENDER_DOMAIN_NOT_CONFIGURED",
        ),
        "sending_disabled" => cause(
            403,
            10203,
            "email.sending.error.email.sending_disabled",
            "E_SENDER_DOMAIN_NOT_AVAILABLE",
        ),
        "domain_not_configured" | "domain_not_verified" => cause(
            403,
            10204,
            "email.sending.error.email.sender_not_configured",
            "E_SENDER_DOMAIN_NOT_AVAILABLE",
        ),
        "domain_not_ready" => cause(
            409,
            10206,
            "email.sending.error.email.sending_not_ready",
            "E_EMAIL_SENDING_NOT_READY",
        ),
        "not_found" => cause(
            404,
            10000,
            "email.sending.error.not_found",
            "E_VALIDATION_ERROR",
        ),
        "rate_limited" | "queue_full" => cause(
            429,
            10004,
            "email.sending.error.throttled",
            "E_RATE_LIMIT_EXCEEDED",
        ),
        _ if error.status.is_client_error() => cause(400, 10001, SCHEMA, "E_VALIDATION_ERROR"),
        _ => cause(
            500,
            10002,
            "email.sending.error.internal_server",
            "E_INTERNAL_SERVER_ERROR",
        ),
    }
}

/// An error in Cloudflare's envelope (ADR-0117 §3); `detail` is the reason for people.
#[derive(Debug)]
pub struct CfError(Refused);

impl From<ApiError> for CfError {
    fn from(error: ApiError) -> Self {
        Self(Refused::from(error))
    }
}

impl From<Refused> for CfError {
    fn from(refused: Refused) -> Self {
        Self(refused)
    }
}

impl From<StoreError> for CfError {
    fn from(error: StoreError) -> Self {
        Self::from(match error {
            StoreError::Rejected("read_only") => ApiError::new(
                StatusCode::FORBIDDEN,
                "read_only",
                "this suppression is read-only",
            ),
            other => ApiError::from(other),
        })
    }
}

impl IntoResponse for CfError {
    fn into_response(self) -> Response {
        let cause = cause_of(&self.0.error);
        let mut response = (
            cause.status,
            Json(json!({
                "success": false,
                "errors": [{
                    "code": cause.code,
                    "message": cause.message,
                    "detail": self.0.error.message(),
                }],
                "messages": [],
                "result": null,
            })),
        )
            .into_response();
        if let Some(after) = self.0.retry_after
            && let Ok(value) = HeaderValue::from_str(&after.to_string())
        {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
        response
    }
}

type CfResult<T> = Result<T, CfError>;

/// Cloudflare's success envelope.
fn ok(result: impl Serialize, info: Option<Value>) -> Response {
    let mut body = json!({
        "success": true,
        "errors": [],
        "messages": [],
        "result": result,
    });
    if let Some(info) = info {
        body["result_info"] = info;
    }
    (StatusCode::OK, Json(body)).into_response()
}

fn bad_request(message: impl Into<String>) -> CfError {
    CfError::from(ApiError::bad_request(message))
}

fn word(code: &'static str, message: impl Into<String>) -> CfError {
    CfError::from(ApiError::new(StatusCode::BAD_REQUEST, code, message))
}

// --------------------------------------------------------------------------------------- send

/// Cloudflare's send result (ADR-0117 §1).
#[derive(Debug, Serialize, ToSchema)]
pub struct SendResult {
    /// The message's `Message-ID`.
    pub message_id: String,
    /// Delivered within the request: always empty (opngw queues every message).
    pub delivered: Vec<String>,
    /// Recipients the message was queued for.
    pub queued: Vec<String>,
    /// Bounced within the request: always empty (bounces arrive as events).
    pub permanent_bounces: Vec<String>,
    /// Recipients dropped because they are suppressed (`drop_suppressed_recipients`).
    pub suppressed_recipients: Vec<String>,
}

/// Cloudflare's envelope around a result (for the API description).
#[derive(Debug, Serialize, ToSchema)]
pub struct SendEnvelope {
    pub success: bool,
    #[schema(value_type = Vec<Object>)]
    pub errors: Vec<Value>,
    #[schema(value_type = Vec<Object>)]
    pub messages: Vec<Value>,
    pub result: SendResult,
}

pub(crate) fn send_result(accepted: &Accepted) -> SendResult {
    SendResult {
        message_id: message_id_header(&accepted.message),
        delivered: Vec::new(),
        queued: accepted.message.recipients.clone(),
        permanent_bounces: Vec::new(),
        suppressed_recipients: accepted.suppressed.clone(),
    }
}

fn sent(accepted: &Accepted) -> Response {
    let mut response = ok(send_result(accepted), None);
    if accepted.replayed {
        response
            .headers_mut()
            .insert("idempotent-replayed", HeaderValue::from_static("true"));
    }
    response
}

async fn send_content(
    state: &AppStateRef,
    caller: Result<Caller, ApiError>,
    tenant: Uuid,
    headers: &HeaderMap,
    (content, body): (Content, &[u8]),
) -> CfResult<Response> {
    let caller = caller?;
    let org = caller.reach(state, tenant, Permission::ConfigWrite).await?;
    let idempotency = idempotency_key(headers)?;
    let origin = match &caller {
        Caller::Key(key) => Origin::Key(key),
        Caller::Member(authed) => Origin::Member(authed),
    };
    let accepted = submit(
        state,
        (tenant, org),
        origin,
        content,
        (idempotency, digest(&SHA256, body).as_ref().to_vec()),
    )
    .await?;
    Ok(sent(&accepted))
}

/// Sends an email (Cloudflare's `POST /accounts/{account_id}/email/sending/send`): the
/// structured builder, checked, queued and answered at once; delivery results arrive as events
/// and webhooks. Sending keys (`Bearer opngw_mail_…`) or members with `config:write`. With an
/// `Idempotency-Key` header, the same request within 24 hours answers the first result again.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/email/sending/send", tag = "email",
    request_body = SendInput,
    params(("tenant" = Uuid, Path),
        ("Idempotency-Key" = Option<String>, Header, description = "opngw: 1–255 characters; a replay answers the first result")),
    responses((status = 200, body = SendEnvelope),
        (status = 400, description = "10001 invalid request, 10200 too big, 10205 recipient suppressed"),
        (status = 401, description = "10101 unauthorized"),
        (status = 403, description = "10102 forbidden, 10105 not entitled, 10203 sending disabled, 10204 sender not configured"),
        (status = 409, description = "10206 sending not ready (domain not verified yet)"),
        (status = 429, description = "10004 throttled (Retry-After)")))]
pub async fn send(
    State(state): State<AppStateRef>,
    caller: Result<Caller, ApiError>,
    Path(tenant): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> CfResult<Response> {
    let input: SendInput = serde_json::from_slice(&body)
        .map_err(|e| bad_request(format!("invalid request body: {e}")))?;
    if input.raw.is_some() {
        return Err(bad_request("raw is not a field of send; use send_raw"));
    }
    send_content(
        &state,
        caller,
        tenant,
        &headers,
        (Content::Input(Box::new(input)), &body),
    )
    .await
}

/// A raw MIME message (Cloudflare's `SendRawRequest`).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SendRawInput {
    /// The envelope sender, on a verified sending domain.
    pub from: String,
    /// The envelope recipients.
    pub recipients: Vec<String>,
    /// The whole MIME message (RFC 5322 headers and body), as text.
    pub mime_message: String,
}

/// Sends a raw MIME email (Cloudflare's `POST …/email/sending/send_raw`): `from` and
/// `recipients` are the envelope; the message is completed (Message-ID, Date) and signed.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/email/sending/send_raw", tag = "email",
    request_body = SendRawInput,
    params(("tenant" = Uuid, Path),
        ("Idempotency-Key" = Option<String>, Header, description = "opngw: 1–255 characters")),
    responses((status = 200, body = SendEnvelope),
        (status = 400, description = "10001, 10200, 10202 invalid email, 10205"),
        (status = 403, description = "10102, 10105, 10203, 10204"),
        (status = 409, description = "10206"), (status = 429, description = "10004")))]
pub async fn send_raw(
    State(state): State<AppStateRef>,
    caller: Result<Caller, ApiError>,
    Path(tenant): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> CfResult<Response> {
    let input: SendRawInput = serde_json::from_slice(&body)
        .map_err(|e| bad_request(format!("invalid request body: {e}")))?;
    let content = Content::Raw {
        from: input.from,
        to: input.recipients,
        raw: input.mime_message.into_bytes(),
    };
    send_content(&state, caller, tenant, &headers, (content, &body)).await
}

// ------------------------------------------------------------------------------- suppressions

/// Where a suppression applies (Cloudflare's scope object).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ScopeView {
    /// Every sending domain of the tenant.
    Account,
    /// One sending domain (the domain of the `from` address).
    SendingDomain { value: String },
}

impl From<&SuppressionScope> for ScopeView {
    fn from(scope: &SuppressionScope) -> Self {
        match scope {
            SuppressionScope::Account => Self::Account,
            SuppressionScope::SendingDomain(value) => Self::SendingDomain {
                value: value.clone(),
            },
        }
    }
}

/// A domain of a scope: lowercase, without trailing dots, letters, digits, `.`, `-`, `_`, at
/// most 253 characters.
fn scope_domain(value: &str) -> Result<String, CfError> {
    let value = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if value.is_empty()
        || value.len() > 253
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(word(
            "invalid_scope_value",
            format!("{value:?} is not a sending domain"),
        ));
    }
    Ok(value)
}

fn scope_of(view: Option<ScopeView>) -> Result<SuppressionScope, CfError> {
    match view {
        None | Some(ScopeView::Account) => Ok(SuppressionScope::Account),
        Some(ScopeView::SendingDomain { value }) => {
            Ok(SuppressionScope::SendingDomain(scope_domain(&value)?))
        }
    }
}

/// A suppression (Cloudflare's `Suppression*Response`).
#[derive(Debug, Serialize, ToSchema)]
pub struct SuppressionResult {
    pub id: Uuid,
    pub email: String,
    /// `manual`, `complaint`, `hard_bounce`, `soft_bounce` or `policy`.
    pub reason: String,
    pub scope: ScopeView,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub created_at: String,
    /// `null` = never.
    pub expires_at: Option<String>,
    /// Set by the server; read-only entries cannot be changed or deleted.
    pub read_only: bool,
    /// opngw: the delivery diagnostic that caused it.
    pub detail: Option<String>,
    /// opngw: the message that caused it.
    pub message_id: Option<Uuid>,
}

fn suppression_result(s: Suppression) -> SuppressionResult {
    SuppressionResult {
        read_only: s.read_only(),
        id: s.id,
        email: s.address,
        reason: s.reason,
        scope: ScopeView::from(&s.scope),
        note: s.note,
        created_at: clock::format(s.created_at),
        expires_at: s.expires_at.map(clock::format),
        detail: s.detail,
        message_id: s.message_id,
    }
}

fn service(state: &AppStateRef) -> Result<&Email, CfError> {
    state
        .email
        .as_deref()
        .ok_or_else(|| ApiError::unavailable("email sending is not configured ([email])").into())
}

async fn member(
    state: &AppStateRef,
    authed: &Result<Authed, ApiError>,
    tenant: Uuid,
    permission: Permission,
) -> CfResult<Uuid> {
    let Ok(authed) = authed else {
        return Err(ApiError::unauthorized().into());
    };
    let (org, scope) = tenant_scope(state, authed, tenant).await?;
    authed.require(permission, scope)?;
    service(state)?;
    Ok(org)
}

fn address(text: &str) -> Result<String, CfError> {
    let address = text.trim().to_ascii_lowercase();
    if opngw_core::manifest::is_email_address(&address) {
        Ok(address)
    } else {
        Err(bad_request(format!("{text:?} is not an email address")))
    }
}

fn expiry(text: &str) -> Result<OffsetDateTime, CfError> {
    let at = OffsetDateTime::parse(text.trim(), &time::format_description::well_known::Rfc3339)
        .map_err(|_| bad_request(format!("expires_at {text:?} is not an RFC 3339 timestamp")))?;
    if at <= clock::now() {
        return Err(bad_request("expires_at is in the past"));
    }
    Ok(at)
}

fn note(text: Option<String>) -> Result<Option<String>, CfError> {
    let note = text.map(|n| n.trim().to_owned()).filter(|n| !n.is_empty());
    if note.as_ref().is_some_and(|n| n.chars().count() > MAX_NOTE) {
        return Err(bad_request(format!(
            "note has at most {MAX_NOTE} characters"
        )));
    }
    Ok(note)
}

/// Filters and page of the suppression list (Cloudflare's query parameters).
#[derive(Debug, Default, Clone, Serialize, Deserialize, IntoParams)]
pub struct SuppressionQuery {
    /// Opaque cursor from `result_info.next_cursor`; carries the filters that produced it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// One address exactly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// 1–1000 (default 100).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_page: Option<i64>,
    /// `manual`, `complaint`, `hard_bounce`, `soft_bounce` or `policy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// `account` or `sending_domain`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_type: Option<String>,
    /// One sending domain; needs `scope_type=sending_domain`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_value: Option<String>,
    /// A whole address exactly, or `user@` for that user on every domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search: Option<String>,
}

/// What a cursor carries: the offset and the filters.
#[derive(Debug, Serialize, Deserialize)]
struct Cursor {
    o: i64,
    f: SuppressionQuery,
}

fn encode_cursor(cursor: &Cursor) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(cursor).unwrap_or_default())
}

fn decode_cursor(text: &str) -> Result<Cursor, CfError> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text.trim())
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or_else(|| bad_request("cursor is not valid"))
}

fn filter_of(query: &SuppressionQuery) -> Result<SuppressionFilter, CfError> {
    if let Some(reason) = &query.reason
        && !SUPPRESSION_REASONS.contains(&reason.as_str())
    {
        return Err(bad_request(format!(
            "reason is one of {}",
            SUPPRESSION_REASONS.join(", ")
        )));
    }
    if let Some(kind) = &query.scope_type
        && !matches!(kind.as_str(), "account" | "sending_domain")
    {
        return Err(bad_request("scope_type is account or sending_domain"));
    }
    let scope_value = match &query.scope_value {
        Some(_) if query.scope_type.as_deref() != Some("sending_domain") => {
            return Err(word(
                "scope_value_requires_type",
                "scope_value needs scope_type=sending_domain",
            ));
        }
        Some(value) => Some(scope_domain(value)?),
        None => None,
    };
    if query
        .search
        .as_ref()
        .is_some_and(|s| s.trim().is_empty() || s.chars().count() > 320)
    {
        return Err(bad_request("search has 1–320 characters"));
    }
    Ok(SuppressionFilter {
        contains: None,
        email: query.email.as_deref().map(address).transpose()?,
        reason: query.reason.clone(),
        scope_type: query.scope_type.clone(),
        scope_value,
        search: query.search.as_deref().map(|s| s.trim().to_owned()),
    })
}

/// The tenant's suppressions, newest first (Cloudflare's list call); expired entries are not
/// listed.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/email/sending/suppressions", tag = "email",
    params(("tenant" = Uuid, Path), SuppressionQuery),
    responses((status = 200, description = "`result`: suppressions; `result_info`: count, per_page, next_cursor")))]
pub async fn suppressions(
    State(state): State<AppStateRef>,
    authed: Result<Authed, ApiError>,
    Path(tenant): Path<Uuid>,
    query: Result<Query<SuppressionQuery>, axum::extract::rejection::QueryRejection>,
) -> CfResult<Response> {
    member(&state, &authed, tenant, Permission::ConfigRead).await?;
    let email = service(&state)?;
    let Query(query) = query.map_err(|e| bad_request(e.body_text()))?;
    let per_page = query.per_page.unwrap_or(PER_PAGE);
    if !(1..=MAX_PER_PAGE).contains(&per_page) {
        return Err(bad_request(format!("per_page is 1–{MAX_PER_PAGE}")));
    }
    let (offset, filters) = match &query.cursor {
        Some(text) => {
            let cursor = decode_cursor(text)?;
            (cursor.o.max(0), cursor.f)
        }
        None => (
            0,
            SuppressionQuery {
                cursor: None,
                per_page: None,
                ..query.clone()
            },
        ),
    };
    let filter = filter_of(&filters)?;
    let (list, total) = email
        .store
        .email_suppressions(tenant, &filter, offset, per_page)
        .await?;
    let count = i64::try_from(list.len()).unwrap_or(i64::MAX);
    let next = (offset + count < total).then(|| {
        encode_cursor(&Cursor {
            o: offset + count,
            f: filters,
        })
    });
    let result: Vec<SuppressionResult> = list.into_iter().map(suppression_result).collect();
    Ok(ok(
        result,
        Some(json!({ "count": count, "per_page": per_page, "next_cursor": next })),
    ))
}

fn suppression_id(text: &str) -> Result<Uuid, CfError> {
    Uuid::try_parse(text.trim()).map_err(|_| ApiError::not_found().into())
}

/// One suppression.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/email/sending/suppressions/{id}",
    tag = "email", params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, description = "`result`: the suppression"),
        (status = 404, description = "10000 not found")))]
pub async fn suppression(
    State(state): State<AppStateRef>,
    authed: Result<Authed, ApiError>,
    Path((tenant, id)): Path<(Uuid, String)>,
) -> CfResult<Response> {
    member(&state, &authed, tenant, Permission::ConfigRead).await?;
    let email = service(&state)?;
    let id = suppression_id(&id)?;
    let found = email
        .store
        .email_suppression(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(ok(suppression_result(found), None))
}

/// A suppression to add (Cloudflare's create body and bulk item).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SuppressionCreate {
    pub email: String,
    /// RFC 3339; omitted or `null` = never.
    #[serde(default)]
    pub expires_at: Option<String>,
    /// At most 1,000 characters.
    #[serde(default)]
    pub note: Option<String>,
    /// Omitted = `{"type": "account"}`.
    #[serde(default)]
    pub scope: Option<ScopeView>,
}

fn manual(tenant: Uuid, input: SuppressionCreate) -> Result<Suppression, CfError> {
    let now = clock::now();
    Ok(Suppression {
        id: Uuid::now_v7(),
        tenant_id: tenant,
        address: address(&input.email)?,
        scope: scope_of(input.scope)?,
        reason: "manual".into(),
        note: note(input.note)?,
        detail: None,
        message_id: None,
        created_at: now,
        updated_at: now,
        expires_at: input.expires_at.as_deref().map(expiry).transpose()?,
    })
}

/// Adds a manual suppression (Cloudflare's create call); an existing mutable entry of the same
/// address and scope is replaced.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/email/sending/suppressions",
    tag = "email", request_body = SuppressionCreate, params(("tenant" = Uuid, Path)),
    responses((status = 200, description = "`result`: {id, scope}"),
        (status = 400, description = "10001 (invalid_scope_value)"),
        (status = 403, description = "the existing entry is read-only")))]
pub async fn create_suppression(
    State(state): State<AppStateRef>,
    authed: Result<Authed, ApiError>,
    Path(tenant): Path<Uuid>,
    body: Bytes,
) -> CfResult<Response> {
    let org = member(&state, &authed, tenant, Permission::ConfigWrite).await?;
    let email = service(&state)?;
    let input: SuppressionCreate = serde_json::from_slice(&body)
        .map_err(|e| bad_request(format!("invalid request body: {e}")))?;
    let suppression = manual(tenant, input)?;
    let Ok(authed) = &authed else {
        return Err(ApiError::unauthorized().into());
    };
    let entry = audit(
        authed,
        org,
        tenant,
        "email.suppression.add",
        format!("email-suppression:{}", suppression.id),
    )
    .after(json!({
        "email": suppression.address,
        "scope": ScopeView::from(&suppression.scope),
        "expires_at": suppression.expires_at.map(clock::format),
    }));
    match email
        .store
        .put_suppression(&suppression, Some(entry))
        .await?
    {
        PutSuppression::Created(s) | PutSuppression::Replaced(s) => Ok(ok(
            json!({ "id": s.id, "scope": ScopeView::from(&s.scope) }),
            None,
        )),
        PutSuppression::ReadOnly(_) => Err(StoreError::Rejected("read_only").into()),
    }
}

/// Changes the expiry or note of a suppression (Cloudflare's edit call): `expires_at: null`
/// makes it permanent, `note: ""` clears the note; the scope cannot change.
#[utoipa::path(patch, path = "/api/v1/tenants/{tenant}/email/sending/suppressions/{id}",
    tag = "email", params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    request_body(content = Object, description = "`expires_at` (RFC 3339 or null), `note`"),
    responses((status = 200, description = "`result`: the suppression"),
        (status = 400, description = "10001 (scope_immutable)"),
        (status = 403, description = "read-only"), (status = 404, description = "10000")))]
pub async fn update_suppression(
    State(state): State<AppStateRef>,
    authed: Result<Authed, ApiError>,
    Path((tenant, id)): Path<(Uuid, String)>,
    body: Bytes,
) -> CfResult<Response> {
    let org = member(&state, &authed, tenant, Permission::ConfigWrite).await?;
    let email = service(&state)?;
    let id = suppression_id(&id)?;
    let Value::Object(fields) = serde_json::from_slice::<Value>(&body)
        .map_err(|e| bad_request(format!("invalid request body: {e}")))?
    else {
        return Err(bad_request("the body is an object"));
    };
    let mut patch = SuppressionPatch::default();
    for (key, value) in fields {
        match (key.as_str(), value) {
            ("scope", _) => {
                return Err(word(
                    "scope_immutable",
                    "the scope of a suppression cannot change; delete and create it again",
                ));
            }
            ("expires_at", Value::Null) => patch.expires_at = Some(None),
            ("expires_at", Value::String(at)) => patch.expires_at = Some(Some(expiry(&at)?)),
            ("note", Value::Null) => patch.note = Some(None),
            ("note", Value::String(text)) => patch.note = Some(note(Some(text))?),
            (other, _) => {
                return Err(bad_request(format!("{other} is not a field to change")));
            }
        }
    }
    let Ok(authed) = &authed else {
        return Err(ApiError::unauthorized().into());
    };
    let entry = audit(
        authed,
        org,
        tenant,
        "email.suppression.update",
        format!("email-suppression:{id}"),
    )
    .after(json!({
        "expires_at": patch.expires_at.map(|a| a.map(clock::format)),
        "note": patch.note.is_some(),
    }));
    let updated = email
        .store
        .update_suppression(tenant, id, &patch, entry)
        .await?;
    Ok(ok(suppression_result(updated), None))
}

/// Deletes a suppression (Cloudflare's delete call): mail goes to the address again in its
/// scope.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/email/sending/suppressions/{id}",
    tag = "email", params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, description = "`result`: {id, scope}"),
        (status = 403, description = "read-only"), (status = 404, description = "10000")))]
pub async fn delete_suppression(
    State(state): State<AppStateRef>,
    authed: Result<Authed, ApiError>,
    Path((tenant, id)): Path<(Uuid, String)>,
) -> CfResult<Response> {
    let org = member(&state, &authed, tenant, Permission::ConfigWrite).await?;
    let email = service(&state)?;
    let id = suppression_id(&id)?;
    let Ok(authed) = &authed else {
        return Err(ApiError::unauthorized().into());
    };
    let entry = audit(
        authed,
        org,
        tenant,
        "email.suppression.remove",
        format!("email-suppression:{id}"),
    );
    let gone = email.store.delete_suppression(tenant, id, entry).await?;
    Ok(ok(
        json!({ "id": gone.id, "scope": ScopeView::from(&gone.scope) }),
        None,
    ))
}

/// Imports per tenant in the last minute.
static IMPORTS: LazyLock<Mutex<HashMap<Uuid, VecDeque<Instant>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn take_import(tenant: Uuid) -> Result<(), u64> {
    let now = Instant::now();
    let mut imports = IMPORTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let recent = imports.entry(tenant).or_default();
    while recent
        .front()
        .is_some_and(|at| now.duration_since(*at) >= Duration::from_secs(60))
    {
        recent.pop_front();
    }
    if recent.len() >= IMPORTS_PER_MINUTE {
        let wait = recent
            .front()
            .map_or(60, |at| 60 - now.duration_since(*at).as_secs());
        return Err(wait.max(1));
    }
    recent.push_back(now);
    Ok(())
}

/// Suppressions to import.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SuppressionImport {
    /// At most 1,000 items like the create call's body (a plain address string also works).
    #[schema(value_type = Vec<Object>)]
    pub items: Vec<Value>,
}

/// Imports suppressions (Cloudflare's bulk call): items with the same address and scope are
/// deduplicated, read-only entries are skipped, existing mutable ones replaced; at most 1,000
/// items and 10 imports per minute.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/email/sending/suppressions/bulk",
    tag = "email", request_body = SuppressionImport, params(("tenant" = Uuid, Path)),
    responses((status = 200, description = "`result`: total, processed, deduplicated, invalid, skipped, errors, items"),
        (status = 429, description = "10004: more than 10 imports per minute")))]
#[allow(clippy::too_many_lines)] // one pass over the items
pub async fn import_suppressions(
    State(state): State<AppStateRef>,
    authed: Result<Authed, ApiError>,
    Path(tenant): Path<Uuid>,
    body: Bytes,
) -> CfResult<Response> {
    let org = member(&state, &authed, tenant, Permission::ConfigWrite).await?;
    let email = service(&state)?;
    let input: SuppressionImport = serde_json::from_slice(&body)
        .map_err(|e| bad_request(format!("invalid request body: {e}")))?;
    if input.items.is_empty() || input.items.len() > MAX_IMPORT {
        return Err(bad_request(format!("items has 1–{MAX_IMPORT} entries")));
    }
    if let Err(wait) = take_import(tenant) {
        return Err(Refused {
            error: ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                format!("at most {IMPORTS_PER_MINUTE} imports per minute"),
            ),
            retry_after: Some(wait),
        }
        .into());
    }
    let total = input.items.len();
    let (mut processed, mut deduplicated, mut invalid, mut skipped, mut errors) = (0, 0, 0, 0, 0);
    let mut seen: HashSet<(String, ScopeView)> = HashSet::new();
    let mut items = Vec::with_capacity(total);
    for (index, item) in input.items.into_iter().enumerate() {
        let item = match item {
            Value::String(email) => json!({ "email": email }),
            other => other,
        };
        let given = item.get("email").and_then(Value::as_str).map(str::to_owned);
        let parsed = serde_json::from_value::<SuppressionCreate>(item)
            .map_err(|e| bad_request(e.to_string()))
            .and_then(|i| manual(tenant, i));
        let suppression = match parsed {
            Ok(s) => s,
            Err(error) => {
                invalid += 1;
                let detail = match &error {
                    CfError(refused) => refused.error.message().to_owned(),
                };
                items.push(json!({
                    "index": index, "status": "invalid", "email": given, "error": detail,
                }));
                continue;
            }
        };
        let scope = ScopeView::from(&suppression.scope);
        if !seen.insert((suppression.address.clone(), scope.clone())) {
            deduplicated += 1;
            continue;
        }
        match email.store.put_suppression(&suppression, None).await {
            Ok(PutSuppression::Created(s) | PutSuppression::Replaced(s)) => {
                processed += 1;
                items.push(json!({
                    "index": index, "status": "processed", "id": s.id,
                    "email": s.address, "scope": scope,
                }));
            }
            Ok(PutSuppression::ReadOnly(s)) => {
                skipped += 1;
                items.push(json!({
                    "index": index, "status": "skipped", "id": s.id, "email": s.address,
                    "scope": scope, "error": "the existing suppression is read-only",
                }));
            }
            Err(error) => {
                errors += 1;
                tracing::error!(%error, "suppression not imported");
                items.push(json!({
                    "index": index, "status": "error", "email": suppression.address,
                    "scope": scope, "error": "internal error",
                }));
            }
        }
    }
    if let Ok(authed) = &authed
        && processed > 0
    {
        let entry = audit(
            authed,
            org,
            tenant,
            "email.suppression.import",
            format!("tenant:{tenant}"),
        )
        .after(json!({ "total": total, "processed": processed }));
        state.store.record_audit(entry).await?;
    }
    Ok(ok(
        json!({
            "total": total,
            "processed": processed,
            "deduplicated": deduplicated,
            "invalid": invalid,
            "skipped": skipped,
            "errors": errors,
            "items": items,
        }),
        None,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn causes_follow_cloudflare() {
        let of =
            |code: &'static str, status: StatusCode| cause_of(&ApiError::new(status, code, "x"));
        let suppressed = of("recipient_suppressed", StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            (
                suppressed.status.as_u16(),
                suppressed.code,
                suppressed.binding
            ),
            (400, 10205, "E_RECIPIENT_SUPPRESSED")
        );
        let big = of("too_large", StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!((big.status.as_u16(), big.code), (400, 10200));
        let ready = of("domain_not_ready", StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!((ready.status.as_u16(), ready.code), (409, 10206));
        let missing = of("domain_not_configured", StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            (missing.status.as_u16(), missing.code, missing.binding),
            (403, 10204, "E_SENDER_DOMAIN_NOT_AVAILABLE")
        );
        assert_eq!(
            of("from_not_allowed", StatusCode::FORBIDDEN).binding,
            "E_SENDER_NOT_VERIFIED"
        );
        assert_eq!(
            of("header_use_api_field", StatusCode::BAD_REQUEST).binding,
            "E_HEADER_USE_API_FIELD"
        );
        assert_eq!(
            of("rate_limited", StatusCode::TOO_MANY_REQUESTS).code,
            10004
        );
        assert_eq!(of("bad_request", StatusCode::BAD_REQUEST).code, 10001);
        assert_eq!(
            of("internal", StatusCode::INTERNAL_SERVER_ERROR).code,
            10002
        );
    }

    #[test]
    fn scopes_are_normalized() {
        assert_eq!(
            scope_domain("Mail.Example.COM.").unwrap(),
            "mail.example.com"
        );
        assert!(scope_domain("bad domain").is_err());
        assert!(scope_domain("").is_err());
        let scope: ScopeView =
            serde_json::from_value(json!({"type": "sending_domain", "value": "x.test"})).unwrap();
        assert_eq!(
            scope,
            ScopeView::SendingDomain {
                value: "x.test".into()
            }
        );
        assert_eq!(
            serde_json::to_value(ScopeView::Account).unwrap(),
            json!({"type": "account"})
        );
    }

    #[test]
    fn cursors_carry_filters() {
        let cursor = Cursor {
            o: 100,
            f: SuppressionQuery {
                reason: Some("manual".into()),
                ..SuppressionQuery::default()
            },
        };
        let back = decode_cursor(&encode_cursor(&cursor)).unwrap();
        assert_eq!(back.o, 100);
        assert_eq!(back.f.reason.as_deref(), Some("manual"));
    }
}
