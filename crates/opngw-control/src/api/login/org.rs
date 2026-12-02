//! Organizations on the sign-in pages (ADR-0050): choosing one, accepting an invitation, and – for
//! members who manage it – members, roles and invitations.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::mailed::{Letter, language, send};
use super::oauth;
use super::signin::{JOINING, Next, home, link, pending};
use super::{realm, signed_in};
use crate::api::{ApiError, ApiResult, AppState, AppStateRef};
use crate::audit::AuditEntry;
use crate::auth::Token;
use crate::clock;
use crate::domain::normalize_email;
use crate::realm::mail::{Kind, Language};
use crate::realm::org::{OrgMember, Organization, Role, RoleKind};
use crate::realm::{Client, Realm, RealmUser};
use crate::store::{LinkKind, RealmLink};

/// Days an invitation is valid.
pub(in crate::api) const INVITE_DAYS: i64 = 7;
/// The same address is invited again after this time at the earliest (by members).
const COOLDOWN: Duration = Duration::minutes(5);
/// Open invitations of an organization (by members).
const MAX_OPEN: usize = 100;
const PAGE: i64 = 25;

/// An invitation to create.
pub(in crate::api) struct Invite<'a> {
    pub(in crate::api) client: Option<&'a Client>,
    pub(in crate::api) org: Option<&'a Organization>,
    pub(in crate::api) roles: Vec<Uuid>,
    pub(in crate::api) email: &'a str,
    /// Who invites: id, and the name the mail shows.
    pub(in crate::api) by: String,
    pub(in crate::api) by_name: Option<&'a str>,
    pub(in crate::api) language: Language,
    pub(in crate::api) mail: bool,
}

/// Creates an invitation: the link, its token, and whether a mail was queued.
pub(in crate::api) async fn create_invitation(
    state: &AppState,
    realm: &Realm,
    invite: Invite<'_>,
    audit: Option<AuditEntry>,
) -> ApiResult<(RealmLink, String, bool)> {
    let token = Token::generate();
    let now = clock::now();
    let link = RealmLink {
        token_hash: token.hash,
        realm_id: realm.id,
        kind: LinkKind::Invite,
        email: invite.email.to_owned(),
        user_id: None,
        client_id: invite.client.map(|c| c.id),
        request_id: None,
        org_id: invite.org.map(|o| o.id),
        roles: invite.roles,
        created_by: Some(invite.by),
        created_at: now,
        expires_at: now + Duration::days(INVITE_DAYS),
    };
    state.realms.create_realm_link(&link, audit).await?;
    let mailed = invite.mail
        && send(
            state,
            realm,
            invite.client,
            &Letter {
                kind: if invite.org.is_some() {
                    Kind::Join
                } else {
                    Kind::Invite
                },
                to: invite.email,
                language: invite.language,
                path: &format!("/invitation?token={}", token.secret),
                until: Some(link.expires_at),
                organization: invite.org.map(|o| o.name.as_str()),
                by: invite.by_name,
            },
        );
    Ok((link, token.secret, mailed))
}

/// The roles with these ids, if all of them are for organizations.
pub(in crate::api) async fn org_roles(
    state: &AppState,
    realm: &Realm,
    ids: &[Uuid],
) -> ApiResult<Vec<Uuid>> {
    let known = state.realm_orgs.realm_roles(realm.id).await?;
    let mut ids = ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    if ids.iter().all(|id| {
        known
            .iter()
            .any(|r| r.id == *id && r.kind == RoleKind::Organization)
    }) {
        Ok(ids)
    } else {
        Err(ApiError::bad_request("unknown role"))
    }
}

/// Makes a person a member as invited; roles that are gone since are left out.
pub(super) async fn add_member(
    state: &AppState,
    realm: &Realm,
    link: &RealmLink,
    user: Uuid,
) -> ApiResult<()> {
    let Some(org) = link.org_id else {
        return Ok(());
    };
    let known = state.realm_orgs.realm_roles(realm.id).await?;
    let mut roles: Vec<Uuid> = link
        .roles
        .iter()
        .copied()
        .filter(|id| known.iter().any(|r| r.id == *id))
        .collect();
    // Somebody who is a member already keeps the roles.
    if let Some(member) = state.realm_orgs.realm_org_member(org, user).await? {
        roles.extend(member.roles);
        roles.sort_unstable();
        roles.dedup();
    }
    Ok(state
        .realm_orgs
        .save_realm_org_member(org, user, &roles, false, None)
        .await?)
}

// ----------------------------------------------------------------------------- choosing

/// An organization of the signed-in person.
#[derive(Serialize)]
pub(super) struct Own {
    id: Uuid,
    name: String,
    roles: Vec<String>,
    /// Whether the person manages it.
    manages: bool,
}

pub(super) async fn own(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<Own>>> {
    let realm = realm(&state, &headers).await?;
    let (_, user) = signed_in(&state, &realm, &headers).await?;
    let mut list = Vec::new();
    for org in state.realm_orgs.realm_orgs_of(user.id).await? {
        let standing = state
            .realm_orgs
            .realm_standing(user.id, Some(org.id))
            .await?
            .unwrap_or_default();
        list.push(Own {
            id: org.id,
            name: org.name,
            roles: standing.roles,
            manages: standing.manages,
        });
    }
    Ok(Json(list))
}

/// The organization a pending request continues with.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Chosen {
    request: Uuid,
    organization: Uuid,
}

pub(super) async fn choose(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<Chosen>,
) -> ApiResult<Json<Next>> {
    let realm = realm(&state, &headers).await?;
    let (session, _) = signed_in(&state, &realm, &headers).await?;
    let (mut request, client) = pending(&state, &realm, &headers, Some(body.request))
        .await?
        .ok_or_else(ApiError::not_found)?;
    if request
        .min_auth_time
        .is_some_and(|min| session.auth_time < min)
    {
        return Err(ApiError::unauthorized());
    }
    // What the application asked for is not up to the person.
    if request.organization.is_some_and(|o| o != body.organization) {
        return Err(ApiError::not_found());
    }
    request.organization = Some(body.organization);
    let redirect = oauth::issue_code(&state, &realm, &client, &request, &session).await?;
    Ok(Json(Next { redirect }))
}

/// Accepting an invitation with an existing account.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Accept {
    token: String,
}

pub(super) async fn accept(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<Accept>,
) -> ApiResult<Json<Next>> {
    let realm = realm(&state, &headers).await?;
    let (_, user) = signed_in(&state, &realm, &headers).await?;
    let link = link(&state, &realm, &body.token, &JOINING).await?;
    if link.org_id.is_none() || link.email != user.email {
        return Err(ApiError::not_found());
    }
    if !state.realms.take_realm_link(&link.token_hash).await? {
        return Err(ApiError::not_found());
    }
    add_member(&state, &realm, &link, user.id).await?;
    let redirect = home(&state, &realm, &link)
        .await?
        .unwrap_or_else(|| "/account".to_owned());
    Ok(Json(Next { redirect }))
}

// ----------------------------------------------------------------------------- managing

/// The organization, if the signed-in person manages it.
async fn managed(
    state: &AppState,
    headers: &HeaderMap,
    org: Uuid,
) -> ApiResult<(Realm, RealmUser, Organization)> {
    let realm = realm(state, headers).await?;
    let (session, user) = signed_in(state, &realm, headers).await?;
    super::account::require_mfa(&realm, session.method)?;
    let manages = state
        .realm_orgs
        .realm_standing(user.id, Some(org))
        .await?
        .is_some_and(|s| s.manages);
    let org = state.realm_orgs.realm_org(realm.id, org).await?;
    match org {
        Some(org) if manages => Ok((realm, user, org)),
        _ => Err(ApiError::not_found()),
    }
}

/// A page of members.
#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct MembersQuery {
    q: String,
    page: i64,
}

/// A role members can have.
#[derive(Serialize)]
struct RoleView {
    id: Uuid,
    name: String,
    description: String,
    manage_members: bool,
}

impl From<Role> for RoleView {
    fn from(role: Role) -> Self {
        Self {
            id: role.id,
            name: role.name,
            description: role.description,
            manage_members: role.manage_members,
        }
    }
}

/// An open invitation.
#[derive(Serialize)]
struct Open {
    email: String,
    roles: Vec<Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
}

/// An organization for those who manage it.
#[derive(Serialize)]
pub(super) struct Managed {
    id: Uuid,
    name: String,
    /// Id of the signed-in person.
    me: Uuid,
    members: Vec<OrgMember>,
    total: i64,
    page_size: i64,
    roles: Vec<RoleView>,
    invitations: Vec<Open>,
    mail: bool,
}

pub(super) async fn read(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(org): Path<Uuid>,
    Query(query): Query<MembersQuery>,
) -> ApiResult<Json<Managed>> {
    let (realm, user, org) = managed(&state, &headers, org).await?;
    let offset = (query.page.clamp(1, 1_000_000) - 1) * PAGE;
    let (members, total) = state
        .realm_orgs
        .realm_org_members(org.id, &query.q, offset, PAGE)
        .await?;
    let roles = state.realm_orgs.realm_roles(realm.id).await?;
    let invitations = open(&state, &realm, org.id)
        .await?
        .into_iter()
        .map(|l| Open {
            email: l.email,
            roles: l.roles,
            expires_at: l.expires_at,
        })
        .collect();
    Ok(Json(Managed {
        id: org.id,
        name: org.name,
        me: user.id,
        members,
        total,
        page_size: PAGE,
        roles: roles
            .into_iter()
            .filter(|r| r.kind == RoleKind::Organization)
            .map(RoleView::from)
            .collect(),
        invitations,
        mail: state.mail.is_some(),
    }))
}

async fn open(state: &AppState, realm: &Realm, org: Uuid) -> ApiResult<Vec<RealmLink>> {
    let links = state
        .realms
        .realm_links(realm.id, LinkKind::Invite, clock::now())
        .await?;
    Ok(links
        .into_iter()
        .filter(|l| l.org_id == Some(org))
        .collect())
}

/// Whom to invite.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InviteBody {
    email: String,
    #[serde(default)]
    roles: Vec<Uuid>,
}

/// A sent invitation; `link` only without a mail server.
#[derive(Serialize)]
pub(super) struct Invited {
    link: Option<String>,
}

pub(super) async fn invite(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(org): Path<Uuid>,
    Json(body): Json<InviteBody>,
) -> ApiResult<Json<Invited>> {
    let (realm, user, org) = managed(&state, &headers, org).await?;
    let email =
        normalize_email(&body.email).ok_or_else(|| ApiError::bad_request("an e-mail address"))?;
    let roles = org_roles(&state, &realm, &body.roles).await?;
    let pending = open(&state, &realm, org.id).await?;
    let now = clock::now();
    if pending.len() >= MAX_OPEN
        || pending
            .iter()
            .any(|l| l.email == email && l.created_at > now - COOLDOWN)
    {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many",
            "too many open invitations, or invited just now",
        ));
    }
    // The application somebody came from is not known here; the person starts at the account page.
    let by_name = plain_name(&user);
    let (_, token, mailed) = create_invitation(
        &state,
        &realm,
        Invite {
            client: None,
            org: Some(&org),
            roles,
            email: &email,
            by: format!("realm_user:{}", user.id),
            by_name: Some(by_name),
            language: language(&headers),
            mail: true,
        },
        None,
    )
    .await?;
    tracing::info!(realm = %realm.id, org = %org.id, by = %user.id, "member invited");
    Ok(Json(Invited {
        link: (!mailed).then(|| format!("{}/invitation?token={token}", realm.issuer)),
    }))
}

/// The name of a person, or the address if the name looks like a link (it is sent to others).
fn plain_name(user: &RealmUser) -> &str {
    let name = user.display_name.as_str();
    let linked = name.contains('/')
        || name
            .split('.')
            .skip(1)
            .any(|rest| rest.starts_with(|c: char| c.is_alphanumeric()));
    if linked { &user.email } else { name }
}

pub(super) async fn withdraw(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((org, email)): Path<(Uuid, String)>,
) -> ApiResult<StatusCode> {
    let (realm, _, org) = managed(&state, &headers, org).await?;
    state
        .realms
        .delete_realm_links(realm.id, LinkKind::Invite, &email, Some(org.id), None)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Roles of a member.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RolesBody {
    roles: Vec<Uuid>,
}

pub(super) async fn set_roles(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((org, member)): Path<(Uuid, Uuid)>,
    Json(body): Json<RolesBody>,
) -> ApiResult<StatusCode> {
    let (realm, user, org) = managed(&state, &headers, org).await?;
    let roles = org_roles(&state, &realm, &body.roles).await?;
    state
        .realm_orgs
        .realm_org_member(org.id, member)
        .await?
        .ok_or_else(ApiError::not_found)?;
    state
        .realm_orgs
        .save_realm_org_member(org.id, member, &roles, true, None)
        .await?;
    tracing::info!(realm = %realm.id, org = %org.id, by = %user.id, member = %member, "roles of a member changed");
    Ok(StatusCode::NO_CONTENT)
}

/// Removes a member; everybody can leave.
pub(super) async fn remove(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((org, member)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let realm = realm(&state, &headers).await?;
    let (_, user) = signed_in(&state, &realm, &headers).await?;
    let org = if user.id == member {
        state
            .realm_orgs
            .realm_org(realm.id, org)
            .await?
            .ok_or_else(ApiError::not_found)?
    } else {
        managed(&state, &headers, org).await?.2
    };
    let manages = state
        .realm_orgs
        .realm_standing(member, Some(org.id))
        .await?
        .is_some_and(|s| s.manages);
    state
        .realm_orgs
        .remove_realm_org_member(org.id, member, manages, None)
        .await?;
    tracing::info!(realm = %realm.id, org = %org.id, by = %user.id, member = %member, "member removed");
    Ok(StatusCode::NO_CONTENT)
}

/// Invitation view data about the organization of a link.
pub(super) async fn of_link(
    state: &AppState,
    realm: &Realm,
    link: &RealmLink,
) -> ApiResult<Option<String>> {
    Ok(match link.org_id {
        Some(org) => state
            .realm_orgs
            .realm_org(realm.id, org)
            .await?
            .map(|o| o.name),
        None => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_look_like_links_are_not_sent() {
        let mut user = RealmUser {
            id: Uuid::nil(),
            realm_id: Uuid::nil(),
            email: "a@example.com".into(),
            email_verified: true,
            display_name: String::new(),
            has_password: false,
            passkeys: 0,
            totp: false,
            locked_until: None,
            disabled_at: None,
            last_sign_in_at: None,
            created_at: clock::now(),
        };
        for (name, shown) in [
            ("Dr. Otto Muster", "Dr. Otto Muster"),
            ("J. R. R. Tolkien", "J. R. R. Tolkien"),
            ("win at evil.example", "a@example.com"),
            ("http://evil", "a@example.com"),
        ] {
            user.display_name = name.into();
            assert_eq!(plain_name(&user), shown);
        }
    }
}
