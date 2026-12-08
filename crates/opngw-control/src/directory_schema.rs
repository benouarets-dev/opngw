//! Directory schema from the manifest (ADR-0076 addendum "directory schema"): the roles, groups
//! and custom profile fields a `kind: oidc` resource defines are created and kept up to date in
//! its user directory by every deployment, marked as managed by the application and resource.
//!
//! Only entries the resource manages change. An entry a person made is taken over when it is
//! identical and reported otherwise; one another resource manages is reported; one the manifest
//! dropped is deleted unless people still have it, which is reported. Reports are kept per
//! environment and shown as deployment warnings (`directory_schema`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::AppState;
use crate::audit::AuditEntry;
use crate::hosting::{DeploymentWarning, PrepareError};
use crate::realm::Realm;
use crate::realm::attributes::{Attribute, AttributeKind};
use crate::realm::org::{ManagedBy, Role, RoleInput, RoleKind};
use crate::store::StoreError;
use opngw_core::manifest::{DirectoryAttributeKind, DirectoryRoleKind, SignIn};

/// The deployment warning's code.
pub const WARNING: &str = "directory_schema";

/// Why entries were not applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// Another application resource manages them.
    ManagedElsewhere,
    /// People made them with other settings.
    Differs,
    /// The manifest dropped them or changed their type, but people still have them.
    InUse,
}

impl Reason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::ManagedElsewhere => "managed_elsewhere",
            Self::Differs => "differs",
            Self::InUse => "in_use",
        }
    }
}

/// What one deployment could not apply for one resource and reason (stored as JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaWarning {
    pub resource: String,
    /// The directory's name.
    pub directory: String,
    pub reason: Reason,
    /// `role:<name>`, `group:<name>`, `attribute:<key>`.
    pub entries: Vec<String>,
}

impl SchemaWarning {
    fn message(&self) -> String {
        let entries = self.entries.join(", ");
        let directory = &self.directory;
        let resource = &self.resource;
        match self.reason {
            Reason::ManagedElsewhere => format!(
                "resources.{resource}: {entries} in user directory “{directory}” are defined by \
                 another application's manifest; this manifest leaves them alone"
            ),
            Reason::Differs => format!(
                "resources.{resource}: {entries} exist in user directory “{directory}” with other \
                 settings; make them match the manifest or delete them in the console so the next \
                 deployment takes them over"
            ),
            Reason::InUse => format!(
                "resources.{resource}: {entries} in user directory “{directory}” were dropped from \
                 the manifest or changed their type, but people still have them; take them away \
                 and deploy again"
            ),
        }
    }

    /// The warning as deployments show it.
    #[must_use]
    pub fn deployment_warning(&self) -> DeploymentWarning {
        DeploymentWarning {
            code: WARNING,
            reason: self.reason.as_str(),
            directory: self.directory.clone(),
            hosts: Vec::new(),
            routes: Vec::new(),
            entries: self.entries.clone(),
            message: self.message(),
            suggested_memory: None,
        }
    }
}

/// The warnings of an application's environments, from their stored JSON.
#[must_use]
pub fn parse_warnings(stored: Vec<(String, String)>) -> BTreeMap<String, Vec<DeploymentWarning>> {
    stored
        .into_iter()
        .filter_map(|(environment, json)| {
            let list: Vec<SchemaWarning> = serde_json::from_str(&json).ok()?;
            Some((
                environment,
                list.iter().map(SchemaWarning::deployment_warning).collect(),
            ))
        })
        .collect()
}

/// Collects entries per reason.
#[derive(Default)]
struct Report(BTreeMap<Reason, Vec<String>>);

impl Report {
    fn add(&mut self, reason: Reason, entry: String) {
        self.0.entry(reason).or_default().push(entry);
    }

    fn into_warnings(self, resource: &str, directory: &str) -> Vec<SchemaWarning> {
        self.0
            .into_iter()
            .map(|(reason, entries)| SchemaWarning {
                resource: resource.to_owned(),
                directory: directory.to_owned(),
                reason,
                entries,
            })
            .collect()
    }
}

type Audit<'a> = &'a (dyn Fn(&'static str) -> AuditEntry + Sync);

fn store_error(resource: &str, error: StoreError) -> PrepareError {
    match error {
        StoreError::Rejected(message) => {
            PrepareError::Refused(format!("resources.{resource}: {message}"))
        }
        other => PrepareError::Internal(other.to_string()),
    }
}

/// Applies the roles, groups and profile fields of sign-in resource `resource` to `realm`;
/// returns what could not be applied.
///
/// # Errors
///
/// A directory limit (`Refused`) or a store failure.
pub(crate) async fn apply(
    state: &AppState,
    application: Uuid,
    (resource, spec): (&str, &SignIn),
    realm: &Realm,
    audit: Audit<'_>,
) -> Result<Vec<SchemaWarning>, PrepareError> {
    let by = ManagedBy {
        application,
        resource: resource.to_owned(),
    };
    let mut report = Report::default();
    roles(state, &by, spec, realm, audit, &mut report).await?;
    groups(state, &by, spec, realm, audit, &mut report).await?;
    attributes(state, &by, spec, realm, audit, &mut report).await?;
    Ok(report.into_warnings(resource, &realm.name))
}

/// The manifest's role as the roles API would store it.
fn wanted_role(
    resource: &str,
    role: &opngw_core::manifest::DirectoryRole,
) -> Result<RoleInput, PrepareError> {
    let mut input = RoleInput {
        name: role.name.clone(),
        description: role.description.clone(),
        kind: match role.kind {
            DirectoryRoleKind::Directory => RoleKind::Directory,
            DirectoryRoleKind::Organization => RoleKind::Organization,
        },
        permissions: role.permissions.clone(),
        manage_members: role.manage_members,
    };
    input
        .check()
        .map_err(|e| PrepareError::Refused(format!("resources.{resource}.roles: {e}")))?;
    Ok(input)
}

fn role_record(role: &Role) -> serde_json::Value {
    serde_json::json!({ "realm": role.realm_id, "role": role.id, "name": role.name,
        "description": role.description, "kind": role.kind, "permissions": role.permissions,
        "manage_members": role.manage_members, "managed_by": role.managed_by })
}

async fn roles(
    state: &AppState,
    by: &ManagedBy,
    spec: &SignIn,
    realm: &Realm,
    audit: Audit<'_>,
    report: &mut Report,
) -> Result<(), PrepareError> {
    let resource = by.resource.as_str();
    let fail = |e| store_error(resource, e);
    let existing = state.realm_orgs.realm_roles(realm.id).await.map_err(fail)?;
    for want in &spec.roles {
        let input = wanted_role(resource, want)?;
        let entry = format!("role:{}", input.name);
        let Some(current) = existing.iter().find(|r| r.name == input.name) else {
            let role = Role {
                id: Uuid::now_v7(),
                realm_id: realm.id,
                name: input.name,
                description: input.description,
                kind: input.kind,
                permissions: input.permissions,
                manage_members: input.manage_members,
                created_at: crate::clock::now(),
                managed_by: Some(by.clone()),
            };
            let record = audit("realm.role_create").after(role_record(&role));
            state
                .store
                .create_managed_role(&role, record)
                .await
                .map_err(fail)?;
            continue;
        };
        let role = Role {
            description: input.description,
            kind: input.kind,
            permissions: input.permissions,
            manage_members: input.manage_members,
            managed_by: Some(by.clone()),
            ..current.clone()
        };
        let same = role.description == current.description
            && role.kind == current.kind
            && role.permissions == current.permissions
            && role.manage_members == current.manage_members;
        match &current.managed_by {
            Some(owner) if owner == by => {
                if same {
                    continue;
                }
                let record = audit("realm.role_update")
                    .before(role_record(current))
                    .after(role_record(&role));
                let applied = state
                    .store
                    .update_managed_role(&role, Some(by), record)
                    .await
                    .map_err(fail)?;
                if !applied && role.kind != current.kind {
                    report.add(Reason::InUse, entry);
                }
            }
            Some(_) => report.add(Reason::ManagedElsewhere, entry),
            None if same => {
                let record = audit("realm.role_adopt").after(role_record(&role));
                state
                    .store
                    .update_managed_role(&role, None, record)
                    .await
                    .map_err(fail)?;
            }
            None => report.add(Reason::Differs, entry),
        }
    }
    for current in existing
        .iter()
        .filter(|r| r.managed_by.as_ref() == Some(by))
    {
        if spec.roles.iter().any(|r| r.name == current.name) {
            continue;
        }
        let record = audit("realm.role_delete").before(role_record(current));
        let deleted = state
            .store
            .delete_managed_role(realm.id, current.id, by, record)
            .await
            .map_err(fail)?;
        if !deleted {
            report.add(Reason::InUse, format!("role:{}", current.name));
        }
    }
    Ok(())
}

async fn groups(
    state: &AppState,
    by: &ManagedBy,
    spec: &SignIn,
    realm: &Realm,
    audit: Audit<'_>,
    report: &mut Report,
) -> Result<(), PrepareError> {
    let resource = by.resource.as_str();
    let fail = |e| store_error(resource, e);
    let existing = state
        .realm_orgs
        .realm_group_entries(realm.id)
        .await
        .map_err(fail)?;
    let entry_for = |action, name: &str| {
        audit(action).after(serde_json::json!({ "realm": realm.id, "group": name,
            "managed_by": by }))
    };
    for name in &spec.groups {
        match existing.iter().find(|g| &g.name == name) {
            None => {
                state
                    .store
                    .create_managed_group(realm.id, name, by, entry_for("realm.group_create", name))
                    .await
                    .map_err(fail)?;
            }
            Some(group) => match &group.managed_by {
                Some(owner) if owner == by => {}
                Some(_) => report.add(Reason::ManagedElsewhere, format!("group:{name}")),
                None => {
                    state
                        .store
                        .adopt_group(realm.id, name, by, entry_for("realm.group_adopt", name))
                        .await
                        .map_err(fail)?;
                }
            },
        }
    }
    for group in existing
        .iter()
        .filter(|g| g.managed_by.as_ref() == Some(by))
    {
        if spec.groups.contains(&group.name) {
            continue;
        }
        let entry = audit("realm.group_delete").before(serde_json::json!({ "realm": realm.id,
            "group": group.name, "managed_by": by }));
        let deleted = state
            .store
            .delete_managed_group(realm.id, &group.name, by, entry)
            .await
            .map_err(fail)?;
        if !deleted {
            report.add(Reason::InUse, format!("group:{}", group.name));
        }
    }
    Ok(())
}

const fn attribute_kind(kind: DirectoryAttributeKind) -> AttributeKind {
    match kind {
        DirectoryAttributeKind::Text => AttributeKind::Text,
        DirectoryAttributeKind::Integer => AttributeKind::Integer,
        DirectoryAttributeKind::Boolean => AttributeKind::Boolean,
    }
}

fn attribute_record(realm: Uuid, field: &Attribute) -> serde_json::Value {
    serde_json::json!({ "realm": realm, "key": field.key, "label": field.label,
        "kind": field.kind, "managed_by": field.managed_by })
}

async fn attributes(
    state: &AppState,
    by: &ManagedBy,
    spec: &SignIn,
    realm: &Realm,
    audit: Audit<'_>,
    report: &mut Report,
) -> Result<(), PrepareError> {
    let resource = by.resource.as_str();
    let fail = |e| store_error(resource, e);
    let existing = state
        .realm_attributes
        .realm_attributes(realm.id)
        .await
        .map_err(fail)?;
    for want in &spec.attributes {
        let field = Attribute {
            key: want.key.clone(),
            label: want.label.trim().to_owned(),
            kind: attribute_kind(want.kind),
            managed_by: Some(by.clone()),
        };
        let entry = format!("attribute:{}", field.key);
        let Some(current) = existing.iter().find(|a| a.key == field.key) else {
            let record = audit("realm.attribute_save").after(attribute_record(realm.id, &field));
            state
                .store
                .create_managed_attribute(realm.id, &field, record)
                .await
                .map_err(fail)?;
            continue;
        };
        let same = field.label == current.label && field.kind == current.kind;
        match &current.managed_by {
            Some(owner) if owner == by => {
                if same {
                    continue;
                }
                let record = audit("realm.attribute_save")
                    .before(attribute_record(realm.id, current))
                    .after(attribute_record(realm.id, &field));
                let applied = state
                    .store
                    .update_managed_attribute(realm.id, &field, Some(by), record)
                    .await
                    .map_err(fail)?;
                if !applied && field.kind != current.kind {
                    report.add(Reason::InUse, entry);
                }
            }
            Some(_) => report.add(Reason::ManagedElsewhere, entry),
            None if same => {
                let record =
                    audit("realm.attribute_adopt").after(attribute_record(realm.id, &field));
                state
                    .store
                    .update_managed_attribute(realm.id, &field, None, record)
                    .await
                    .map_err(fail)?;
            }
            None => report.add(Reason::Differs, entry),
        }
    }
    for current in existing
        .iter()
        .filter(|a| a.managed_by.as_ref() == Some(by))
    {
        if spec.attributes.iter().any(|a| a.key == current.key) {
            continue;
        }
        let record = audit("realm.attribute_delete").before(attribute_record(realm.id, current));
        let deleted = state
            .store
            .delete_managed_attribute(realm.id, &current.key, by, record)
            .await
            .map_err(fail)?;
        if !deleted {
            report.add(Reason::InUse, format!("attribute:{}", current.key));
        }
    }
    Ok(())
}

/// Stores what an environment's deployment could not apply (nothing: removes the record).
///
/// # Errors
///
/// A store failure.
pub(crate) async fn record(
    state: &AppState,
    application: Uuid,
    environment: &str,
    warnings: &[SchemaWarning],
) -> Result<(), PrepareError> {
    let json =
        serde_json::to_string(warnings).map_err(|e| PrepareError::Internal(e.to_string()))?;
    state
        .store
        .set_directory_schema_warnings(application, environment, &json)
        .await
        .map_err(|e| PrepareError::Internal(e.to_string()))
}
