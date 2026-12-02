//! Data subject rights (GDPR Art. 15 and 17, ADR-0039): everything stored about an account as one
//! download, erasing an account, and erasing what the gateways recorded for one credential.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::tokens::TokenInfo;
use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::domain::{OrgMembership, Permission, Scope, TenantMembership, User};
use crate::store::CredentialErasure;

/// Everything stored about an account (GDPR Art. 15).
#[derive(Serialize, ToSchema)]
pub struct AccountExport {
    /// Time of the export.
    #[serde(with = "time::serde::rfc3339")]
    pub exported_at: OffsetDateTime,
    /// The account.
    pub user: User,
    /// Organization memberships.
    pub organizations: Vec<OrgMembership>,
    /// Tenant memberships.
    pub tenants: Vec<TenantMembership>,
    /// Passkeys (no key material).
    pub passkeys: Vec<PasskeyRecord>,
    /// Active sessions.
    pub sessions: Vec<SessionRecord>,
    /// Management tokens (no secrets).
    pub tokens: Vec<TokenInfo>,
    /// What identity providers provisioned about the account (SCIM).
    pub provisioned: Vec<ProvisionedRecord>,
    /// Audit records the account made or is the subject of, as stored.
    #[schema(value_type = Vec<Object>)]
    pub audit: Vec<opngw_core::audit::ExportRecord>,
}

/// A passkey of the account.
#[derive(Serialize, ToSchema)]
pub struct PasskeyRecord {
    /// Label.
    pub name: String,
    /// Registration time.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last sign-in with it.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
}

/// A person as an identity provider described them.
#[derive(Serialize, ToSchema)]
pub struct ProvisionedRecord {
    /// Name of the user at the identity provider.
    pub user_name: String,
    /// Address.
    pub email: String,
    /// Display name.
    pub display_name: String,
    /// Id at the identity provider.
    pub external_id: Option<String>,
    /// Whether the person is active there.
    pub active: bool,
    /// Groups.
    pub groups: Vec<String>,
}

/// A session of the account.
#[derive(Serialize, ToSchema)]
pub struct SessionRecord {
    /// Start.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last activity.
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen_at: OffsetDateTime,
    /// Expiry.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// "Stay signed in".
    pub persistent: bool,
}

async fn account_export(state: &AppState, user: Uuid) -> ApiResult<AccountExport> {
    let (user, organizations, tenants) = state
        .store
        .user_with_memberships(user)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let passkeys = state
        .store
        .passkeys(user.id)
        .await?
        .into_iter()
        .map(|p| PasskeyRecord {
            name: p.name,
            created_at: p.created_at,
            last_used_at: p.last_used_at,
        })
        .collect();
    let sessions = state
        .store
        .user_sessions(user.id)
        .await?
        .into_iter()
        .map(|s| SessionRecord {
            created_at: s.created_at,
            last_seen_at: s.last_seen_at,
            expires_at: s.expires_at,
            persistent: s.persistent,
        })
        .collect();
    let tokens = state
        .store
        .management_tokens(user.id)
        .await?
        .into_iter()
        .map(TokenInfo::from)
        .collect();
    let mut provisioned = Vec::new();
    for person in state.scim.scim_records(user.id).await? {
        let groups = state.scim.scim_groups_of(person.id).await?;
        provisioned.push(ProvisionedRecord {
            user_name: person.attributes.user_name,
            email: person.attributes.email,
            display_name: person.attributes.display_name,
            external_id: person.attributes.external_id,
            active: person.attributes.active,
            groups: groups.into_iter().map(|(_, name, _)| name).collect(),
        });
    }
    let audit = state.store.audit_about_user(user.id).await?;
    Ok(AccountExport {
        exported_at: crate::clock::now(),
        user,
        organizations,
        tenants,
        passkeys,
        sessions,
        tokens,
        provisioned,
        audit,
    })
}

/// Everything stored about the signed-in account (GDPR Art. 15).
#[utoipa::path(get, path = "/api/v1/me/export", tag = "account",
    responses((status = 200, body = AccountExport)))]
pub async fn export_me(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<AccountExport>> {
    Ok(Json(account_export(&state, authed.actor.user.id).await?))
}

/// Confirmation of an erasure: the account's e-mail address.
#[derive(Deserialize, ToSchema)]
pub struct EraseRequest {
    /// E-mail address of the account to erase.
    pub email: String,
}

/// Erases the signed-in account (GDPR Art. 17). The body repeats its e-mail address.
#[utoipa::path(delete, path = "/api/v1/me", tag = "account", request_body = EraseRequest,
    responses((status = 204), (status = 422, body = super::ErrorBody)))]
pub async fn erase_me(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<EraseRequest>,
) -> ApiResult<StatusCode> {
    let user = &authed.actor.user;
    if !input.email.trim().eq_ignore_ascii_case(&user.email) {
        return Err(ApiError::bad_request(
            "confirm with the account's e-mail address",
        ));
    }
    let entry = AuditEntry::new(Some(user.id), "user.erase", format!("user:{}", user.id));
    state.store.erase_user(user.id, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// An account by e-mail address.
#[derive(Deserialize, ToSchema, utoipa::IntoParams)]
pub struct AccountQuery {
    /// E-mail address.
    pub email: String,
}

async fn account_by_email(state: &AppState, email: &str) -> ApiResult<User> {
    state
        .store
        .user_by_email(&email.trim().to_ascii_lowercase())
        .await?
        .ok_or_else(ApiError::not_found)
}

/// Everything stored about an account, for a data subject request (platform administrators;
/// audited).
#[utoipa::path(get, path = "/api/v1/platform/users/export", tag = "platform",
    params(AccountQuery), responses((status = 200, body = AccountExport)))]
pub async fn export_user(
    State(state): State<AppStateRef>,
    authed: Authed,
    Query(query): Query<AccountQuery>,
) -> ApiResult<Json<AccountExport>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let user = account_by_email(&state, &query.email).await?;
    let export = account_export(&state, user.id).await?;
    state
        .store
        .record_audit(AuditEntry::new(
            Some(authed.actor.user.id),
            "user.export",
            format!("user:{}", user.id),
        ))
        .await?;
    Ok(Json(export))
}

/// Erases an account for a data subject request (platform administrators).
#[utoipa::path(post, path = "/api/v1/platform/users/erase", tag = "platform",
    request_body = EraseRequest, responses((status = 204), (status = 422, body = super::ErrorBody)))]
pub async fn erase_user(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<EraseRequest>,
) -> ApiResult<StatusCode> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let user = account_by_email(&state, &input.email).await?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "user.erase",
        format!("user:{}", user.id),
    );
    state.store.erase_user(user.id, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Erases the traffic records, usage and quota counters of one API key or OAuth client (tenant
/// admins, e.g. on request of the person the key belongs to). The traffic log filtered by the
/// credential is the matching export.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/credentials/{credential}/data",
    tag = "logs", params(("tenant" = Uuid, Path), ("credential" = String, Path)),
    responses((status = 200, body = CredentialErasure)))]
pub async fn erase_credential(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, credential)): Path<(Uuid, String)>,
) -> ApiResult<Json<CredentialErasure>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::MembersManage, scope)?;
    let credential = credential.trim();
    if credential.is_empty() || credential.len() > 200 {
        return Err(ApiError::bad_request(
            "credential: an API key id or OAuth client id",
        ));
    }
    // Pinned tenants: the gateways of the region erase first; all of them must confirm.
    let mut regional = 0;
    if let Some(region) = super::traffic::region_of(&state, tenant).await? {
        let filter = opngw_core::regional::QueryFilter {
            credential: Some(credential.to_owned()),
            ..opngw_core::regional::QueryFilter::default()
        };
        let body = serde_json::to_vec(&filter).unwrap_or_default();
        let answers = state
            .hub
            .regional()
            .ask(&region, tenant, "erase_credential", &body)
            .await;
        if answers.missing > 0 {
            return Err(ApiError::unavailable(format!(
                "{} gateway(s) of region {region} did not confirm the erasure; try again",
                answers.missing
            )));
        }
        regional = answers
            .payloads
            .iter()
            .filter_map(|p| serde_json::from_slice::<u64>(p).ok())
            .sum::<u64>();
    }
    let entry = audit(
        &authed,
        org,
        tenant,
        "credential.erase",
        format!("credential:{credential}"),
    )
    .before(serde_json::json!({ "regional_traffic": regional }));
    let mut erased = state
        .store
        .erase_credential(tenant, credential, entry)
        .await?;
    erased.traffic += regional;
    Ok(Json(erased))
}
