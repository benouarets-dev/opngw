use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde::Deserialize;
use utoipa::ToSchema;
use uuid::Uuid;

use super::realms::{entry, find, find_user, user_entry};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::domain::{Permission, is_valid_slug};
use crate::realm::attributes::{Attribute, AttributeKind, AttributeValues};

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route("/tenants/{tenant}/realms/{realm}/attributes", get(list))
        .route(
            "/tenants/{tenant}/realms/{realm}/attributes/{key}",
            delete(remove).put(save),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/users/{user}/attributes",
            get(values).put(set_values),
        )
}

/// Lists the custom profile fields of this directory.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realms/{realm}/attributes", tag = "user directories",
    params(("tenant" = Uuid, Path), ("realm" = Uuid, Path)),
    responses((status = 200, body = Vec<Attribute>)))]
pub async fn list(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<Vec<Attribute>>> {
    let (_, realm) = find(&state, &authed, tenant, realm, Some(Permission::PeopleRead)).await?;
    Ok(Json(
        state.realm_attributes.realm_attributes(realm.id).await?,
    ))
}

/// Profile field metadata.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AttributeInput {
    label: String,
    kind: AttributeKind,
}

/// Defines a profile field or changes its label.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/realms/{realm}/attributes/{key}", tag = "user directories",
    params(("tenant" = Uuid, Path), ("realm" = Uuid, Path), ("key" = String, Path)),
    request_body = AttributeInput, responses((status = 200, body = Attribute)))]
pub async fn save(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, key)): Path<(Uuid, Uuid, String)>,
    Json(input): Json<AttributeInput>,
) -> ApiResult<Json<Attribute>> {
    let (org, realm) = find(
        &state,
        &authed,
        tenant,
        realm,
        Some(Permission::MembersManage),
    )
    .await?;
    let label = input.label.trim();
    if !is_valid_slug(&key)
        || label.is_empty()
        || label.chars().count() > 80
        || label.chars().any(char::is_control)
    {
        return Err(ApiError::bad_request(
            "attribute requires a slug and a label of 1–80 characters",
        ));
    }
    if let Some(by) = managed(&state, realm.id, &key).await? {
        return Err(super::realm_orgs::managed_by_manifest("attribute", &by));
    }
    let field = Attribute {
        key,
        label: label.to_owned(),
        kind: input.kind,
        managed_by: None,
    };
    let audit = entry(&authed, org, tenant, "realm.attribute_save", realm.id)
        .after(serde_json::json!({ "key": field.key, "kind": field.kind }));
    state
        .realm_attributes
        .save_realm_attribute(realm.id, &field, audit)
        .await?;
    Ok(Json(field))
}

/// The application resource that manages a profile field, if any.
async fn managed(
    state: &super::AppState,
    realm: Uuid,
    key: &str,
) -> ApiResult<Option<crate::realm::org::ManagedBy>> {
    Ok(state
        .realm_attributes
        .realm_attributes(realm)
        .await?
        .into_iter()
        .find(|a| a.key == key)
        .and_then(|a| a.managed_by))
}

/// Deletes a profile field and its values.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/realms/{realm}/attributes/{key}", tag = "user directories",
    params(("tenant" = Uuid, Path), ("realm" = Uuid, Path), ("key" = String, Path)),
    responses((status = 204)))]
pub async fn remove(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, key)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<StatusCode> {
    let (org, realm) = find(
        &state,
        &authed,
        tenant,
        realm,
        Some(Permission::MembersManage),
    )
    .await?;
    if let Some(by) = managed(&state, realm.id, &key).await? {
        return Err(super::realm_orgs::managed_by_manifest("attribute", &by));
    }
    let audit = entry(&authed, org, tenant, "realm.attribute_delete", realm.id)
        .before(serde_json::json!({ "key": key }));
    state
        .realm_attributes
        .delete_realm_attribute(realm.id, &key, audit)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Reads the custom profile values of a person.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realms/{realm}/users/{user}/attributes", tag = "user directories",
    params(("tenant" = Uuid, Path), ("realm" = Uuid, Path), ("user" = Uuid, Path)),
    responses((status = 200, body = std::collections::BTreeMap<String, crate::realm::attributes::AttributeValue>)))]
pub async fn values(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, user)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<Json<AttributeValues>> {
    let (_, realm, user) =
        find_user(&state, &authed, tenant, realm, user, Permission::PeopleRead).await?;
    Ok(Json(
        state
            .realm_attributes
            .realm_user_attributes(realm.id, user.id)
            .await?,
    ))
}

/// Replaces the custom profile values of a person. Omit a key to clear it.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/realms/{realm}/users/{user}/attributes", tag = "user directories",
    params(("tenant" = Uuid, Path), ("realm" = Uuid, Path), ("user" = Uuid, Path)),
    request_body = std::collections::BTreeMap<String, crate::realm::attributes::AttributeValue>,
    responses((status = 204)))]
pub async fn set_values(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, user)): Path<(Uuid, Uuid, Uuid)>,
    Json(values): Json<AttributeValues>,
) -> ApiResult<StatusCode> {
    let (org, realm, user) = find_user(
        &state,
        &authed,
        tenant,
        realm,
        user,
        Permission::PeopleManage,
    )
    .await?;
    if values.len() > 32
        || values
            .iter()
            .any(|(key, value)| !is_valid_slug(key) || !value.valid())
    {
        return Err(ApiError::bad_request("invalid custom profile values"));
    }
    let audit = user_entry(&authed, org, tenant, "realm.user_attributes", user.id);
    state
        .realm_attributes
        .set_realm_user_attributes(realm.id, user.id, &values, audit)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
