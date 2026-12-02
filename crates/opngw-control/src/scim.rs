//! SCIM 2.0 resources and their protocol rules (RFC 7643, RFC 7644; ADR-0046): the subset identity
//! providers use to create, change and deactivate people and groups. Pure functions over JSON; the
//! endpoints are in `api::scim`, the records in `store::scim`.

use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

/// Schema of users.
pub const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
/// Schema of groups.
pub const GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
/// Schema of list answers.
pub const LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
/// Schema of errors.
pub const ERROR: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
/// Schema of patches.
pub const PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
/// Most resources of one list answer.
pub const MAX_RESULTS: usize = 200;
/// Most operations of one patch.
const MAX_OPERATIONS: usize = 100;
/// Longest attribute.
const MAX_TEXT: usize = 256;

/// Why a request is not acceptable (`400` with a `scimType`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invalid {
    /// `scimType` of RFC 7644 §3.12.
    pub kind: &'static str,
    /// For people.
    pub detail: String,
}

fn invalid<T>(kind: &'static str, detail: impl Into<String>) -> Result<T, Invalid> {
    Err(Invalid {
        kind,
        detail: detail.into(),
    })
}

/// A person as the identity provider describes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimUser {
    /// Id of the resource (not of the account).
    pub id: Uuid,
    /// Console account.
    pub user_id: Uuid,
    /// The changeable attributes.
    pub attributes: UserAttributes,
    /// Creation.
    pub created_at: OffsetDateTime,
    /// Last change.
    pub updated_at: OffsetDateTime,
}

/// Attributes of a person that matter here; others are accepted and ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAttributes {
    /// `userName`, lower case.
    pub user_name: String,
    /// Sign-in address: primary (or first) of `emails`, else `userName`; lower case.
    pub email: String,
    /// `externalId`.
    pub external_id: Option<String>,
    /// `displayName`, else from `name`, else the address.
    pub display_name: String,
    /// `active`.
    pub active: bool,
}

/// A group of the identity provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimGroup {
    /// Id of the resource.
    pub id: Uuid,
    /// The changeable attributes.
    pub attributes: GroupAttributes,
    /// Members (SCIM user ids).
    pub members: Vec<Uuid>,
    /// Creation.
    pub created_at: OffsetDateTime,
    /// Last change.
    pub updated_at: OffsetDateTime,
}

/// Attributes of a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupAttributes {
    /// `displayName`.
    pub display_name: String,
    /// `externalId`.
    pub external_id: Option<String>,
}

/// An attribute of an object; names are case-insensitive (RFC 7643 §2.1).
fn get<'a>(object: &'a Value, name: &str) -> &'a Value {
    object
        .as_object()
        .and_then(|o| o.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)))
        .map_or(&Value::Null, |(_, v)| v)
}

fn text(value: &Value) -> Option<&str> {
    value.as_str().map(str::trim).filter(|s| !s.is_empty())
}

fn limited(name: &str, value: Option<&str>) -> Result<Option<String>, Invalid> {
    match value {
        Some(v) if v.chars().count() > MAX_TEXT => {
            invalid("invalidValue", format!("{name} is longer than {MAX_TEXT}"))
        }
        Some(v) if v.chars().any(char::is_control) => {
            invalid("invalidValue", format!("{name} has control characters"))
        }
        v => Ok(v.map(str::to_owned)),
    }
}

/// `true`/`false`, also as text (Entra ID sends `"False"`).
fn boolean(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(b) => Some(*b),
        Value::String(s) if s.eq_ignore_ascii_case("true") => Some(true),
        Value::String(s) if s.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

/// The address of `emails`: the primary one, else the first.
fn primary_email(emails: &Value) -> Option<&str> {
    let list = emails.as_array()?;
    list.iter()
        .find(|e| boolean(get(e, "primary")) == Some(true))
        .or_else(|| list.first())
        .and_then(|e| text(get(e, "value")))
}

/// `name` as one text.
fn full_name(name: &Value) -> Option<String> {
    if let Some(formatted) = text(get(name, "formatted")) {
        return Some(formatted.to_owned());
    }
    let parts: Vec<&str> = ["givenName", "familyName"]
        .iter()
        .filter_map(|part| text(get(name, part)))
        .collect();
    (!parts.is_empty()).then(|| parts.join(" "))
}

/// Reads a person (`POST`, `PUT`).
///
/// # Errors
///
/// Returns what is missing or not acceptable.
pub fn read_user(body: &Value) -> Result<UserAttributes, Invalid> {
    let Some(user_name) = limited("userName", text(get(body, "userName")))? else {
        return invalid("invalidValue", "userName is required");
    };
    let user_name = user_name.to_lowercase();
    let email = primary_email(get(body, "emails"))
        .unwrap_or(&user_name)
        .to_lowercase();
    let email = check_email(&email)?;
    let display_name = match limited("displayName", text(get(body, "displayName")))? {
        Some(name) => name,
        None => limited("name", full_name(get(body, "name")).as_deref())?
            .unwrap_or_else(|| email.clone()),
    };
    let active = match get(body, "active") {
        Value::Null => true,
        value => match boolean(value) {
            Some(active) => active,
            None => return invalid("invalidValue", "active must be true or false"),
        },
    };
    Ok(UserAttributes {
        external_id: limited("externalId", text(get(body, "externalId")))?,
        user_name,
        email,
        display_name,
        active,
    })
}

fn check_email(email: &str) -> Result<String, Invalid> {
    let valid = email.len() <= 254
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && crate::domains::normalize(domain).as_deref() == Some(domain)
        })
        && email.chars().all(|c| !c.is_whitespace() && !c.is_control());
    if valid {
        Ok(email.to_owned())
    } else {
        invalid(
            "invalidValue",
            "userName or emails must hold an e-mail address",
        )
    }
}

/// Reads a group (`POST`, `PUT`) and its members.
///
/// # Errors
///
/// Returns what is missing or not acceptable.
pub fn read_group(body: &Value) -> Result<(GroupAttributes, Vec<Uuid>), Invalid> {
    let Some(display_name) = limited("displayName", text(get(body, "displayName")))? else {
        return invalid("invalidValue", "displayName is required");
    };
    let attributes = GroupAttributes {
        display_name,
        external_id: limited("externalId", text(get(body, "externalId")))?,
    };
    Ok((attributes, read_members(get(body, "members"))?))
}

/// Ids of `members`: a list of `{ "value": "<id>" }`, or one of them.
fn read_members(value: &Value) -> Result<Vec<Uuid>, Invalid> {
    let one = |member: &Value| {
        text(get(member, "value"))
            .or_else(|| text(member))
            .and_then(|id| id.parse().ok())
            .map_or_else(
                || invalid("invalidValue", "members need the id of a user"),
                Ok,
            )
    };
    match value {
        Value::Null => Ok(Vec::new()),
        Value::Array(list) => list.iter().map(one).collect(),
        member => Ok(vec![one(member)?]),
    }
}

/// What a patch operation does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Add,
    Remove,
    Replace,
}

/// Operations of a patch: kind, path (lower case, without schema prefix) and value.
fn operations(body: &Value) -> Result<Vec<(Op, String, &Value)>, Invalid> {
    let Some(list) = get(body, "Operations").as_array() else {
        return invalid("invalidSyntax", "Operations is required");
    };
    if list.is_empty() || list.len() > MAX_OPERATIONS {
        return invalid("tooMany", format!("1 to {MAX_OPERATIONS} operations"));
    }
    list.iter()
        .map(|operation| {
            let op = match text(get(operation, "op"))
                .map(str::to_ascii_lowercase)
                .as_deref()
            {
                Some("add") => Op::Add,
                Some("remove") => Op::Remove,
                Some("replace") => Op::Replace,
                _ => return invalid("invalidSyntax", "op must be add, remove or replace"),
            };
            let path = text(get(operation, "path")).unwrap_or_default();
            if path.len() > 1024 {
                return invalid("invalidPath", "the path is too long");
            }
            Ok((op, bare(path), get(operation, "value")))
        })
        .collect()
}

/// A path without the schema it may start with.
fn bare(path: &str) -> String {
    for schema in [USER, GROUP] {
        if let Some(rest) = path
            .get(..schema.len())
            .filter(|head| head.eq_ignore_ascii_case(schema))
            .and_then(|_| path.get(schema.len()..))
        {
            return rest.trim_start_matches(':').to_owned();
        }
    }
    path.to_owned()
}

/// Applies a patch to a person.
///
/// # Errors
///
/// Returns why the patch is not acceptable (nothing is applied then).
pub fn patch_user(current: &UserAttributes, body: &Value) -> Result<UserAttributes, Invalid> {
    let mut user = current.clone();
    for (op, path, value) in operations(body)? {
        if path.is_empty() {
            let Some(values) = value.as_object().filter(|_| op != Op::Remove) else {
                return invalid("noTarget", "an operation without path needs an object");
            };
            for (name, value) in values {
                patch_attribute(&mut user, op, &bare(name), value)?;
            }
        } else {
            patch_attribute(&mut user, op, &path, value)?;
        }
    }
    Ok(user)
}

fn patch_attribute(
    user: &mut UserAttributes,
    op: Op,
    path: &str,
    value: &Value,
) -> Result<(), Invalid> {
    let lower = path.to_ascii_lowercase();
    match lower.as_str() {
        "username" | "active" if op == Op::Remove => {
            return invalid("mutability", format!("{path} cannot be removed"));
        }
        "username" => {
            let Some(name) = limited("userName", text(value))? else {
                return invalid("invalidValue", "userName must be text");
            };
            let name = name.to_lowercase();
            // The address follows the user name as long as it was the same.
            if user.email == user.user_name {
                user.email = check_email(&name)?;
            }
            user.user_name = name;
        }
        "active" => match boolean(value) {
            Some(active) => user.active = active,
            None => return invalid("invalidValue", "active must be true or false"),
        },
        "externalid" if op == Op::Remove => user.external_id = None,
        "externalid" => user.external_id = limited("externalId", text(value))?,
        "displayname" if op != Op::Remove => {
            if let Some(name) = limited("displayName", text(value))? {
                user.display_name = name;
            }
        }
        "name" | "name.formatted" if op != Op::Remove => {
            let name = full_name(value).or_else(|| text(value).map(str::to_owned));
            if let Some(name) = limited("name", name.as_deref())? {
                user.display_name = name;
            }
        }
        "emails" if op != Op::Remove => {
            if let Some(email) = primary_email(value) {
                user.email = check_email(&email.to_lowercase())?;
            }
        }
        // `emails[type eq "work"].value` and the like: one address is kept.
        _ if lower.starts_with("emails[") && lower.ends_with("].value") && op != Op::Remove => {
            if let Some(email) = text(value) {
                user.email = check_email(&email.to_lowercase())?;
            }
        }
        // Other attributes (departments, phone numbers, …) are not stored.
        _ => {}
    }
    Ok(())
}

/// How a patch changes the members of a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberChange {
    /// Add these.
    Add(Vec<Uuid>),
    /// Remove these.
    Remove(Vec<Uuid>),
    /// Exactly these.
    Replace(Vec<Uuid>),
}

/// Applies a patch to a group: new attributes and member changes in order.
///
/// # Errors
///
/// Returns why the patch is not acceptable.
pub fn patch_group(
    current: &GroupAttributes,
    body: &Value,
) -> Result<(GroupAttributes, Vec<MemberChange>), Invalid> {
    let mut group = current.clone();
    let mut changes = Vec::new();
    for (op, path, value) in operations(body)? {
        if path.is_empty() {
            let Some(values) = value.as_object().filter(|_| op != Op::Remove) else {
                return invalid("noTarget", "an operation without path needs an object");
            };
            for (name, value) in values {
                patch_group_attribute(&mut group, &mut changes, op, &bare(name), value)?;
            }
        } else {
            patch_group_attribute(&mut group, &mut changes, op, &path, value)?;
        }
    }
    Ok((group, changes))
}

fn patch_group_attribute(
    group: &mut GroupAttributes,
    changes: &mut Vec<MemberChange>,
    op: Op,
    path: &str,
    value: &Value,
) -> Result<(), Invalid> {
    let lower = path.to_ascii_lowercase();
    match lower.as_str() {
        "displayname" => match limited("displayName", text(value))? {
            Some(name) if op != Op::Remove => group.display_name = name,
            _ => return invalid("invalidValue", "displayName must be text"),
        },
        "externalid" if op == Op::Remove => group.external_id = None,
        "externalid" => group.external_id = limited("externalId", text(value))?,
        "members" => changes.push(match op {
            Op::Add => MemberChange::Add(read_members(value)?),
            Op::Replace => MemberChange::Replace(read_members(value)?),
            Op::Remove if value.is_null() => MemberChange::Replace(Vec::new()),
            Op::Remove => MemberChange::Remove(read_members(value)?),
        }),
        // `members[value eq "<id>"]`
        _ if lower.starts_with("members[") && op == Op::Remove => {
            let id = path
                .get("members[".len()..)
                .and_then(|rest| rest.strip_suffix(']'))
                .and_then(|filter| parse_filter(filter).ok())
                .filter(|f| f.attribute == "value")
                .and_then(|f| f.value.parse().ok());
            match id {
                Some(id) => changes.push(MemberChange::Remove(vec![id])),
                None => return invalid("invalidPath", "members[value eq \"<id>\"] expected"),
            }
        }
        _ => {}
    }
    Ok(())
}

/// `attribute eq "value"`, the filter identity providers look resources up with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    /// Attribute, lower case.
    pub attribute: String,
    /// Value.
    pub value: String,
}

/// Parses a filter.
///
/// # Errors
///
/// Returns `invalidFilter` for anything but one equality.
pub fn parse_filter(filter: &str) -> Result<Filter, Invalid> {
    let parse = || {
        let (attribute, rest) = filter.trim().split_once(char::is_whitespace)?;
        let (operator, value) = rest.trim_start().split_once(char::is_whitespace)?;
        if !operator.eq_ignore_ascii_case("eq") {
            return None;
        }
        let value = match serde_json::from_str(value.trim()).ok()? {
            Value::String(text) => text,
            Value::Bool(b) => b.to_string(),
            _ => return None,
        };
        Some(Filter {
            attribute: bare(attribute).to_ascii_lowercase(),
            value,
        })
    };
    if filter.len() > 1024 {
        return invalid("invalidFilter", "the filter is too long");
    }
    parse().map_or_else(
        || {
            invalid(
                "invalidFilter",
                "only `attribute eq \"value\"` is supported",
            )
        },
        Ok,
    )
}

fn timestamp(at: OffsetDateTime) -> String {
    crate::clock::format(at)
}

/// A person as resource.
#[must_use]
pub fn user_json(user: &ScimUser, groups: &[(Uuid, String)], base: &str) -> Value {
    let a = &user.attributes;
    let mut value = json!({
        "schemas": [USER],
        "id": user.id,
        "userName": a.user_name,
        "displayName": a.display_name,
        "name": { "formatted": a.display_name },
        "active": a.active,
        "emails": [{ "value": a.email, "type": "work", "primary": true }],
        "groups": groups.iter().map(|(id, name)| json!({ "value": id, "display": name,
            "$ref": format!("{base}/Groups/{id}") })).collect::<Vec<_>>(),
        "meta": {
            "resourceType": "User",
            "created": timestamp(user.created_at),
            "lastModified": timestamp(user.updated_at),
            "location": format!("{base}/Users/{}", user.id),
        },
    });
    if let Some(external) = &a.external_id {
        value["externalId"] = external.as_str().into();
    }
    value
}

/// A group as resource; `with_members` is false for `excludedAttributes=members`.
#[must_use]
pub fn group_json(group: &ScimGroup, base: &str, with_members: bool) -> Value {
    let mut value = json!({
        "schemas": [GROUP],
        "id": group.id,
        "displayName": group.attributes.display_name,
        "meta": {
            "resourceType": "Group",
            "created": timestamp(group.created_at),
            "lastModified": timestamp(group.updated_at),
            "location": format!("{base}/Groups/{}", group.id),
        },
    });
    if let Some(external) = &group.attributes.external_id {
        value["externalId"] = external.as_str().into();
    }
    if with_members {
        value["members"] = group
            .members
            .iter()
            .map(|id| json!({ "value": id, "$ref": format!("{base}/Users/{id}") }))
            .collect();
    }
    value
}

/// A list answer.
#[must_use]
pub fn list_json(resources: &[Value], total: usize, start: usize) -> Value {
    json!({
        "schemas": [LIST],
        "totalResults": total,
        "startIndex": start,
        "itemsPerPage": resources.len(),
        "Resources": resources,
    })
}

/// `ServiceProviderConfig`.
#[must_use]
pub fn service_provider_config(base: &str) -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": { "supported": true },
        "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
        "filter": { "supported": true, "maxResults": MAX_RESULTS },
        "changePassword": { "supported": false },
        "sort": { "supported": false },
        "etag": { "supported": false },
        "authenticationSchemes": [{
            "type": "oauthbearertoken",
            "name": "OAuth Bearer Token",
            "description": "SCIM token of the tenant",
            "primary": true,
        }],
        "meta": { "resourceType": "ServiceProviderConfig",
            "location": format!("{base}/ServiceProviderConfig") },
    })
}

/// `ResourceTypes`.
#[must_use]
pub fn resource_types(base: &str) -> Vec<Value> {
    [("User", "/Users", USER), ("Group", "/Groups", GROUP)]
        .iter()
        .map(|(name, endpoint, schema)| {
            json!({
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                "id": name,
                "name": name,
                "endpoint": endpoint,
                "schema": schema,
                "meta": { "resourceType": "ResourceType",
                    "location": format!("{base}/ResourceTypes/{name}") },
            })
        })
        .collect()
}

/// `Schemas`: the attributes that are kept.
#[must_use]
pub fn schemas(base: &str) -> Vec<Value> {
    let attribute = |name: &str, kind: &str, multi: bool, required: bool, unique: &str| {
        json!({ "name": name, "type": kind, "multiValued": multi, "required": required,
            "caseExact": false, "mutability": "readWrite", "returned": "default",
            "uniqueness": unique })
    };
    let mut emails = attribute("emails", "complex", true, false, "none");
    emails["subAttributes"] = json!([
        attribute("value", "string", false, false, "none"),
        attribute("primary", "boolean", false, false, "none"),
    ]);
    let mut members = attribute("members", "complex", true, false, "none");
    members["subAttributes"] = json!([attribute("value", "string", false, false, "none")]);
    let schema = |id: &str, name: &str, attributes: Vec<Value>| {
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
            "id": id,
            "name": name,
            "attributes": attributes,
            "meta": { "resourceType": "Schema", "location": format!("{base}/Schemas/{id}") },
        })
    };
    vec![
        schema(
            USER,
            "User",
            vec![
                attribute("userName", "string", false, true, "server"),
                attribute("displayName", "string", false, false, "none"),
                attribute("active", "boolean", false, false, "none"),
                emails,
            ],
        ),
        schema(
            GROUP,
            "Group",
            vec![
                attribute("displayName", "string", false, true, "server"),
                members,
            ],
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user() -> UserAttributes {
        read_user(
            &json!({ "schemas": [USER], "userName": "Ada@Corp.example", "externalId": "42",
            "name": { "givenName": "Ada", "familyName": "Lovelace" },
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": { "department": "x" } }),
        )
        .unwrap()
    }

    fn patch(operations: &Value) -> Result<UserAttributes, Invalid> {
        patch_user(
            &user(),
            &json!({ "schemas": [PATCH], "Operations": operations }),
        )
    }

    #[test]
    fn reads_people() {
        let u = user();
        assert_eq!(u.user_name, "ada@corp.example");
        assert_eq!(u.email, "ada@corp.example");
        assert_eq!(u.display_name, "Ada Lovelace");
        assert!(u.active);
        let u = read_user(&json!({ "USERNAME": "ada", "active": "False", "displayName": " Ada ",
            "emails": [{ "value": "other@corp.example" }, { "value": "Ada@corp.example", "primary": true }] }))
        .unwrap();
        assert_eq!((u.email.as_str(), u.active), ("ada@corp.example", false));
        assert_eq!(u.display_name, "Ada");
        for bad in [
            json!({}),
            json!({ "userName": "ada" }),
            json!({ "userName": "ada@localhost" }),
            json!({ "userName": "@corp.example" }),
            json!({ "userName": "a b@corp.example" }),
            json!({ "userName": "a@b@corp.example" }),
            json!({ "userName": "ada@corp.example", "active": 1 }),
            json!({ "userName": format!("{}@corp.example", "a".repeat(300)) }),
            json!({ "userName": "ada@corp.example", "displayName": "a\u{0}b" }),
        ] {
            assert!(read_user(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn patches_people_as_identity_providers_send_it() {
        // Okta: without path.
        let u = patch(&json!([{ "op": "replace", "value": { "active": false } }])).unwrap();
        assert!(!u.active);
        // Entra ID: capitalized, text booleans, filtered paths, schema prefixes.
        let u = patch(&json!([
            { "op": "Replace", "path": "active", "value": "False" },
            { "op": "Replace", "path": "emails[type eq \"work\"].value", "value": "Ada2@corp.example" },
            { "op": "Add", "path": "urn:ietf:params:scim:schemas:core:2.0:User:displayName", "value": "A. Lovelace" },
            { "op": "Remove", "path": "externalId" },
            { "op": "Add", "path": "title", "value": "Countess" },
        ]))
        .unwrap();
        assert_eq!((u.active, u.email.as_str()), (false, "ada2@corp.example"));
        assert_eq!(u.display_name, "A. Lovelace");
        assert_eq!(u.external_id, None);
        let u =
            patch(&json!([{ "op": "replace", "path": "userName", "value": "new@corp.example" }]))
                .unwrap();
        assert_eq!(u.email, "new@corp.example", "followed the user name");
        for bad in [
            json!([]),
            json!([{ "op": "move", "path": "active" }]),
            json!([{ "op": "replace", "path": "active", "value": "maybe" }]),
            json!([{ "op": "remove", "path": "userName" }]),
            json!([{ "op": "remove" }]),
            json!([{ "op": "replace", "path": "userName", "value": "not an address" }]),
            json!("x"),
        ] {
            assert!(patch(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn patches_groups() {
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        let (group, members) =
            read_group(&json!({ "displayName": "Editors", "members": [{ "value": a }] })).unwrap();
        assert_eq!(members, [a]);
        let patch = |operations: &Value| {
            patch_group(
                &group,
                &json!({ "schemas": [PATCH], "Operations": operations }),
            )
        };
        let (renamed, changes) = patch(&json!([
            { "op": "Add", "path": "members", "value": [{ "value": a }, { "value": b }] },
            { "op": "Remove", "path": format!("members[value eq \"{a}\"]") },
            { "op": "remove", "path": "members", "value": [{ "value": b }] },
            { "op": "replace", "value": { "displayName": "Writers", "members": [{ "value": b }] } },
            { "op": "remove", "path": "members" },
        ]))
        .unwrap();
        assert_eq!(renamed.display_name, "Writers");
        assert_eq!(
            changes,
            [
                MemberChange::Add(vec![a, b]),
                MemberChange::Remove(vec![a]),
                MemberChange::Remove(vec![b]),
                MemberChange::Replace(vec![b]),
                MemberChange::Replace(vec![]),
            ]
        );
        for bad in [
            json!([{ "op": "add", "path": "members", "value": [{ "value": "x" }] }]),
            json!([{ "op": "remove", "path": "members[value eq 1]" }]),
            json!([{ "op": "remove", "path": "members[display eq \"x\"]" }]),
            json!([{ "op": "remove", "path": "displayName" }]),
        ] {
            assert!(patch(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn filters_are_one_equality() {
        let f = parse_filter(r#"userName eq "ada \"x\"@corp.example""#).unwrap();
        assert_eq!(f.attribute, "username");
        assert_eq!(f.value, "ada \"x\"@corp.example");
        assert_eq!(
            parse_filter(&format!("{USER}:externalId EQ \"1\""))
                .unwrap()
                .attribute,
            "externalid"
        );
        for bad in [
            "",
            "userName",
            "userName eq",
            "userName eq x",
            "userName co \"a\"",
            "userName eq \"a\" or id eq \"b\"",
        ] {
            assert_eq!(
                parse_filter(bad).unwrap_err().kind,
                "invalidFilter",
                "{bad}"
            );
        }
    }
}
