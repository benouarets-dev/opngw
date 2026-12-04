//! SCIM 2.0 server of a directory organization (RFC 7644, ADR-0109) under
//! `/scim/v2/directory/{org}`: the organization's identity provider creates, updates and
//! deactivates its people and groups. The subset and the pure functions are those of the console's
//! SCIM server (ADR-0046, `scim.rs`).
//!
//! A token reaches its own organization only. People are created only with an address in a
//! verified domain of the organization; deactivation disables the account and ends every session
//! and token of the person at once.

use std::collections::BTreeSet;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::Value;
use uuid::Uuid;

use super::scim::{ListQuery, MAX_BODY, ScimError, ScimResult, answer, body, id, list, ok};
use super::{AppState, AppStateRef};
use crate::audit::AuditEntry;
use crate::auth;
use crate::clock;
use crate::realm::Realm;
use crate::realm::sso::domain_of;
use crate::scim::{self, Invalid, MemberChange, ScimGroup, ScimUser, UserAttributes};
use crate::store::{ScimGroupRow, ScimLookup, ScimPerson, sso_audit_subject};

/// People per organization.
const MAX_USERS: usize = 20_000;
/// Groups per organization.
const MAX_GROUPS: usize = 1_000;

/// Routes of the organizations' SCIM servers.
pub(super) fn router() -> Router<AppStateRef> {
    let base = "/scim/v2/directory/{org}";
    Router::new()
        .route(&format!("{base}/ServiceProviderConfig"), get(config))
        .route(&format!("{base}/ResourceTypes"), get(resource_types))
        .route(&format!("{base}/Schemas"), get(schemas))
        .route(&format!("{base}/Users"), get(users).post(create_user))
        .route(
            &format!("{base}/Users/{{id}}"),
            get(user)
                .put(replace_user)
                .patch(patch_user)
                .delete(delete_user),
        )
        .route(&format!("{base}/Groups"), get(groups).post(create_group))
        .route(
            &format!("{base}/Groups/{{id}}"),
            get(group)
                .put(replace_group)
                .patch(patch_group)
                .delete(delete_group),
        )
        .layer(DefaultBodyLimit::max(MAX_BODY))
}

/// The organization a token provisions.
struct Caller {
    realm: Realm,
    org: Uuid,
    owner: Uuid,
    base: String,
}

impl Caller {
    fn entry(&self, action: &'static str) -> AuditEntry {
        AuditEntry::new(None, action, sso_audit_subject(self.org))
            .org(self.owner)
            .tenant(self.realm.tenant_id)
    }
}

async fn caller(state: &AppState, headers: &HeaderMap, org: &str) -> ScimResult<Caller> {
    let unauthorized = || ScimError::new(StatusCode::UNAUTHORIZED, "a valid token is required");
    let secret = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, secret)| {
            scheme.eq_ignore_ascii_case("bearer")
                && secret.trim().starts_with(super::realm_sso::SCIM_PREFIX)
        })
        .map(|(_, secret)| secret.trim())
        .ok_or_else(unauthorized)?;
    let (_, realm, token_org) = state
        .realm_sso
        .realm_scim_caller(&auth::hash_token(secret))
        .await?
        .ok_or_else(unauthorized)?;
    // The token names the organization; the path only has to agree.
    if org.parse() != Ok(token_org) {
        return Err(unauthorized());
    }
    let realm = state.realms.realm(realm).await?.ok_or_else(unauthorized)?;
    let owner = state
        .store
        .tenant(realm.tenant_id)
        .await?
        .ok_or_else(unauthorized)?
        .organization_id;
    Ok(Caller {
        base: super::realm_sso::scim_url(state, token_org)
            .unwrap_or_else(|| format!("/scim/v2/directory/{token_org}")),
        realm,
        org: token_org,
        owner,
    })
}

// ----------------------------------------------------------------------------- discovery

async fn config(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(org): Path<String>,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &org).await?;
    Ok(ok(&scim::service_provider_config(&caller.base)))
}

async fn resource_types(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(org): Path<String>,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &org).await?;
    let types = scim::resource_types(&caller.base);
    Ok(ok(&scim::list_json(&types, types.len(), 1)))
}

async fn schemas(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(org): Path<String>,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &org).await?;
    let schemas = scim::schemas(&caller.base);
    Ok(ok(&scim::list_json(&schemas, schemas.len(), 1)))
}

// ----------------------------------------------------------------------------- people

fn resource(person: &ScimPerson) -> ScimUser {
    ScimUser {
        id: person.user_id,
        user_id: person.user_id,
        attributes: UserAttributes {
            user_name: person.user_name.clone(),
            email: person.email.clone(),
            external_id: person.external_id.clone(),
            display_name: person.display_name.clone(),
            active: person.active,
        },
        created_at: person.created_at,
        updated_at: person.updated_at,
    }
}

async fn user_view(state: &AppState, caller: &Caller, person: &ScimPerson) -> ScimResult<Value> {
    let groups: Vec<(Uuid, String)> = state
        .realm_sso
        .scim_groups_of_person(caller.org, person.user_id)
        .await?
        .into_iter()
        .map(|(id, name, _)| (id, name))
        .collect();
    Ok(scim::user_json(&resource(person), &groups, &caller.base))
}

/// What a list filter selects.
enum Selection {
    /// Everything.
    All,
    /// Nothing (an id that cannot exist).
    Nothing,
    /// What matches.
    Only(ScimLookup),
}

impl Selection {
    fn lookup(&self) -> Option<&ScimLookup> {
        match self {
            Self::Only(lookup) => Some(lookup),
            _ => None,
        }
    }
}

fn lookup(filter: Option<&str>, groups: bool) -> ScimResult<Selection> {
    let Some(filter) = filter.map(scim::parse_filter).transpose()? else {
        return Ok(Selection::All);
    };
    Ok(Selection::Only(match (filter.attribute.as_str(), groups) {
        ("id", _) => match filter.value.parse() {
            Ok(id) => ScimLookup::Id(id),
            Err(_) => return Ok(Selection::Nothing),
        },
        ("username", false) => ScimLookup::Name(filter.value.to_lowercase()),
        ("displayname", true) => ScimLookup::Name(filter.value),
        ("externalid", _) => ScimLookup::ExternalId(filter.value),
        ("emails" | "emails.value", false) => ScimLookup::Email(filter.value.to_lowercase()),
        (other, _) => {
            return Err(Invalid {
                kind: "invalidFilter",
                detail: format!("cannot filter by {other}"),
            }
            .into());
        }
    }))
}

async fn users(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(org): Path<String>,
    Query(query): Query<ListQuery>,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &org).await?;
    let (start, count) = query.page();
    let filter = lookup(query.filter.as_deref(), false)?;
    if matches!(filter, Selection::Nothing) {
        return Ok(list(&[], 0, start));
    }
    let (found, total) = state
        .realm_sso
        .scim_people(caller.org, filter.lookup(), start - 1, count)
        .await?;
    let mut resources = Vec::with_capacity(found.len());
    for person in &found {
        resources.push(user_view(&state, &caller, person).await?);
    }
    Ok(list(&resources, total, start))
}

async fn find_person(state: &AppState, caller: &Caller, user: &str) -> ScimResult<ScimPerson> {
    state
        .realm_sso
        .scim_person(caller.org, id(user)?)
        .await?
        .ok_or_else(ScimError::not_found)
}

async fn user(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((org, user)): Path<(String, String)>,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &org).await?;
    let person = find_person(&state, &caller, &user).await?;
    Ok(ok(&user_view(&state, &caller, &person).await?))
}

/// Whether the organization verified the address's domain.
async fn owned(state: &AppState, caller: &Caller, email: &str) -> ScimResult<()> {
    let owned = match domain_of(email) {
        Some(domain) => state.realm_sso.sso_owns(caller.org, domain).await?,
        None => false,
    };
    if owned {
        Ok(())
    } else {
        Err(Invalid {
            kind: "invalidValue",
            detail: "the address is not in a verified domain of this organization".into(),
        }
        .into())
    }
}

/// Roles of a provisioned person: the connection's default roles and those of its groups.
async fn roles_of(state: &AppState, caller: &Caller, user: Uuid) -> ScimResult<Vec<Uuid>> {
    let Some((connection, _)) = state.realm_sso.sso_connection(caller.org).await? else {
        return Ok(Vec::new());
    };
    let groups: Vec<String> = state
        .realm_sso
        .scim_groups_of_person(caller.org, user)
        .await?
        .into_iter()
        .flat_map(|(_, name, external)| std::iter::once(name).chain(external))
        .collect();
    let names = connection
        .roles_for(Some(&groups))
        .unwrap_or_else(|| connection.default_roles.clone());
    super::realm_sso::resolve_roles(state, caller.realm.id, &names)
        .await
        .map_err(|e| ScimError::new(e.status(), e.message()))
}

fn person_from(attributes: &UserAttributes, user: Uuid) -> ScimPerson {
    let now = clock::now();
    ScimPerson {
        user_id: user,
        user_name: attributes.user_name.clone(),
        external_id: attributes.external_id.clone(),
        active: attributes.active,
        email: attributes.email.clone(),
        display_name: attributes.display_name.chars().take(100).collect(),
        created_at: now,
        updated_at: now,
    }
}

fn audit_person(
    caller: &Caller,
    action: &'static str,
    user: Uuid,
    a: &UserAttributes,
) -> AuditEntry {
    caller.entry(action).after(serde_json::json!({
        "user": user, "user_name": a.user_name, "email": a.email, "active": a.active,
    }))
}

async fn create_user(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(org): Path<String>,
    bytes: Bytes,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &org).await?;
    let attributes = scim::read_user(&body(&bytes)?)?;
    let (_, total) = state.realm_sso.scim_people(caller.org, None, 0, 0).await?;
    if total >= MAX_USERS {
        return Err(ScimError::new(
            StatusCode::FORBIDDEN,
            format!("at most {MAX_USERS} users"),
        ));
    }
    owned(&state, &caller, &attributes.email).await?;
    let defaults = roles_of(&state, &caller, Uuid::nil()).await?;
    let person = person_from(&attributes, Uuid::nil());
    let user = state
        .realm_sso
        .create_scim_person(
            caller.realm.id,
            caller.org,
            &person,
            &defaults,
            caller
                .entry("realm_scim.user_create")
                .after(serde_json::json!({
                    "user_name": attributes.user_name, "email": attributes.email,
                    "active": attributes.active,
                })),
        )
        .await
        .map_err(|e| match e {
            crate::store::StoreError::Conflict => {
                ScimError::uniqueness("this person is provisioned already")
            }
            e => e.into(),
        })?;
    let person = find_person(&state, &caller, &user.to_string()).await?;
    Ok(answer(
        StatusCode::CREATED,
        &user_view(&state, &caller, &person).await?,
    ))
}

async fn update_user(
    state: &AppState,
    caller: &Caller,
    person: &ScimPerson,
    attributes: UserAttributes,
) -> ScimResult<Response> {
    let before = resource(person).attributes;
    if before != attributes {
        if before.email != attributes.email {
            // Addresses move within the organization's domains only.
            owned(state, caller, &attributes.email).await?;
        }
        let mut changed = person_from(&attributes, person.user_id);
        changed.created_at = person.created_at;
        let roles = roles_of(state, caller, person.user_id).await?;
        let action = match (before.active, attributes.active) {
            (true, false) => "realm_scim.user_deactivate",
            (false, true) => "realm_scim.user_activate",
            _ => "realm_scim.user_update",
        };
        let audit = audit_person(caller, action, person.user_id, &attributes)
            .before(serde_json::json!({ "email": before.email, "active": before.active }));
        state
            .realm_sso
            .update_scim_person(caller.org, &changed, &roles, audit)
            .await
            .map_err(|e| match e {
                crate::store::StoreError::Conflict => {
                    ScimError::uniqueness("the user name or address is taken")
                }
                e => e.into(),
            })?;
        if before.active && !attributes.active {
            crate::api::config::zero_trust_revoked(state).await;
        }
    }
    let updated = find_person(state, caller, &person.user_id.to_string()).await?;
    Ok(ok(&user_view(state, caller, &updated).await?))
}

async fn replace_user(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((org, user)): Path<(String, String)>,
    bytes: Bytes,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &org).await?;
    let person = find_person(&state, &caller, &user).await?;
    let attributes = scim::read_user(&body(&bytes)?)?;
    update_user(&state, &caller, &person, attributes).await
}

async fn patch_user(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((org, user)): Path<(String, String)>,
    bytes: Bytes,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &org).await?;
    let person = find_person(&state, &caller, &user).await?;
    let attributes = scim::patch_user(&resource(&person).attributes, &body(&bytes)?)?;
    update_user(&state, &caller, &person, attributes).await
}

async fn delete_user(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((org, user)): Path<(String, String)>,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &org).await?;
    let person = find_person(&state, &caller, &user).await?;
    let audit = audit_person(
        &caller,
        "realm_scim.user_delete",
        person.user_id,
        &resource(&person).attributes,
    );
    state
        .realm_sso
        .delete_scim_person(caller.org, person.user_id, audit)
        .await?;
    crate::api::config::zero_trust_revoked(&state).await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ----------------------------------------------------------------------------- groups

fn group_resource(group: &ScimGroupRow) -> ScimGroup {
    ScimGroup {
        id: group.id,
        attributes: group.attributes.clone(),
        members: group.members.clone(),
        created_at: group.created_at,
        updated_at: group.updated_at,
    }
}

async fn groups(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(org): Path<String>,
    Query(query): Query<ListQuery>,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &org).await?;
    let (start, count) = query.page();
    let filter = lookup(query.filter.as_deref(), true)?;
    if matches!(filter, Selection::Nothing) {
        return Ok(list(&[], 0, start));
    }
    let (found, total) = state
        .realm_sso
        .scim_org_groups(caller.org, filter.lookup(), start - 1, count)
        .await?;
    let resources: Vec<Value> = found
        .iter()
        .map(|g| scim::group_json(&group_resource(g), &caller.base, query.with_members()))
        .collect();
    Ok(list(&resources, total, start))
}

async fn find_group(state: &AppState, caller: &Caller, group: &str) -> ScimResult<ScimGroupRow> {
    state
        .realm_sso
        .scim_org_group(caller.org, id(group)?)
        .await?
        .ok_or_else(ScimError::not_found)
}

async fn group(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((org, group)): Path<(String, String)>,
    Query(query): Query<ListQuery>,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &org).await?;
    let group = find_group(&state, &caller, &group).await?;
    Ok(ok(&scim::group_json(
        &group_resource(&group),
        &caller.base,
        query.with_members(),
    )))
}

/// Saves a group and gives the people whose groups changed their roles again.
async fn store_group(
    state: &AppState,
    caller: &Caller,
    group: &ScimGroupRow,
    before: &[Uuid],
    action: &'static str,
) -> ScimResult<()> {
    for member in &group.members {
        if state
            .realm_sso
            .scim_person(caller.org, *member)
            .await?
            .is_none()
        {
            return Err(Invalid {
                kind: "invalidValue",
                detail: format!("{member} is not a provisioned user"),
            }
            .into());
        }
    }
    let audit = caller.entry(action).after(serde_json::json!({
        "group": group.id, "display_name": group.attributes.display_name,
        "members": group.members.len(),
    }));
    state
        .realm_sso
        .save_scim_group(caller.realm.id, caller.org, group, audit)
        .await
        .map_err(|e| match e {
            crate::store::StoreError::Conflict => {
                ScimError::uniqueness("a group with this name exists")
            }
            e => e.into(),
        })?;
    let affected: BTreeSet<Uuid> = before.iter().chain(&group.members).copied().collect();
    sync_roles(state, caller, affected).await
}

/// Gives active provisioned people the roles of their groups.
async fn sync_roles(state: &AppState, caller: &Caller, people: BTreeSet<Uuid>) -> ScimResult<()> {
    for user in people {
        let Some(person) = state.realm_sso.scim_person(caller.org, user).await? else {
            continue;
        };
        if !person.active {
            continue;
        }
        let roles = roles_of(state, caller, user).await?;
        state
            .realm_orgs
            .save_realm_org_member(caller.org, user, &roles, false, None)
            .await?;
    }
    Ok(())
}

async fn create_group(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(org): Path<String>,
    bytes: Bytes,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &org).await?;
    let (attributes, members) = scim::read_group(&body(&bytes)?)?;
    let (_, total) = state
        .realm_sso
        .scim_org_groups(caller.org, None, 0, 0)
        .await?;
    if total >= MAX_GROUPS {
        return Err(ScimError::new(
            StatusCode::FORBIDDEN,
            format!("at most {MAX_GROUPS} groups"),
        ));
    }
    let now = clock::now();
    let group = ScimGroupRow {
        id: Uuid::now_v7(),
        attributes,
        members,
        created_at: now,
        updated_at: now,
    };
    store_group(&state, &caller, &group, &[], "realm_scim.group_create").await?;
    let saved = find_group(&state, &caller, &group.id.to_string()).await?;
    Ok(answer(
        StatusCode::CREATED,
        &scim::group_json(&group_resource(&saved), &caller.base, true),
    ))
}

async fn replace_group(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((org, group)): Path<(String, String)>,
    bytes: Bytes,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &org).await?;
    let current = find_group(&state, &caller, &group).await?;
    let (attributes, members) = scim::read_group(&body(&bytes)?)?;
    let group = ScimGroupRow {
        attributes,
        members,
        ..current.clone()
    };
    store_group(
        &state,
        &caller,
        &group,
        &current.members,
        "realm_scim.group_update",
    )
    .await?;
    let saved = find_group(&state, &caller, &group.id.to_string()).await?;
    Ok(ok(&scim::group_json(
        &group_resource(&saved),
        &caller.base,
        true,
    )))
}

async fn patch_group(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((org, group)): Path<(String, String)>,
    bytes: Bytes,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &org).await?;
    let current = find_group(&state, &caller, &group).await?;
    let (attributes, changes) = scim::patch_group(&current.attributes, &body(&bytes)?)?;
    let mut members = current.members.clone();
    for change in changes {
        match change {
            MemberChange::Add(add) => {
                for id in add {
                    if !members.contains(&id) {
                        members.push(id);
                    }
                }
            }
            MemberChange::Remove(remove) => members.retain(|m| !remove.contains(m)),
            MemberChange::Replace(all) => members = all,
        }
    }
    let group = ScimGroupRow {
        attributes,
        members,
        ..current.clone()
    };
    store_group(
        &state,
        &caller,
        &group,
        &current.members,
        "realm_scim.group_update",
    )
    .await?;
    let saved = find_group(&state, &caller, &group.id.to_string()).await?;
    Ok(ok(&scim::group_json(
        &group_resource(&saved),
        &caller.base,
        true,
    )))
}

async fn delete_group(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((org, group)): Path<(String, String)>,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &org).await?;
    let group = find_group(&state, &caller, &group).await?;
    let audit = caller.entry("realm_scim.group_delete").before(
        serde_json::json!({ "group": group.id, "display_name": group.attributes.display_name }),
    );
    state
        .realm_sso
        .delete_scim_group(caller.org, group.id, audit)
        .await?;
    sync_roles(&state, &caller, group.members.iter().copied().collect()).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
