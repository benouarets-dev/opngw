//! Roles, groups and profile fields a manifest defines in a user directory (ADR-0076 addendum
//! "directory schema"). Every change names the application resource that manages the entry
//! before it (`before`), so a person's change or another deployment in between is not
//! overwritten: the change then does not apply and the caller reports it.

use async_trait::async_trait;
use uuid::Uuid;

use super::sqlite::{append_audit, map_conflict};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;
use crate::realm::attributes::Attribute;
use crate::realm::org::{ManagedBy, Role};

/// Somebody has the role (everywhere or in an organization).
const ROLE_HELD: &str = "(EXISTS (SELECT 1 FROM realm_user_roles h WHERE h.role_id = realm_roles.id) \
     OR EXISTS (SELECT 1 FROM realm_org_roles h WHERE h.role_id = realm_roles.id))";

/// The entry is managed by `before` (`?` application, `?` resource; both NULL for nobody).
const BEFORE: &str =
    "managed_application IS NOT DISTINCT FROM ? AND managed_resource IS NOT DISTINCT FROM ?";

#[async_trait]
pub trait DirectorySchemaStore: Send + Sync + std::fmt::Debug {
    /// Creates a role a manifest defines (`role.managed_by`); `Rejected` at 100 roles.
    async fn create_managed_role(&self, role: &Role, audit: AuditEntry) -> StoreResult<()>;
    /// Changes a role to `role` (its settings and `managed_by`) if `before` manages it; a new kind
    /// only while nobody has it. `false` if not.
    async fn update_managed_role(
        &self,
        role: &Role,
        before: Option<&ManagedBy>,
        audit: AuditEntry,
    ) -> StoreResult<bool>;
    /// Deletes a role `by` manages that nobody has; `false` if it is held or not `by`'s.
    async fn delete_managed_role(
        &self,
        realm: Uuid,
        role: Uuid,
        by: &ManagedBy,
        audit: AuditEntry,
    ) -> StoreResult<bool>;

    /// Creates a group `by` manages; `Rejected` at 100 groups.
    async fn create_managed_group(
        &self,
        realm: Uuid,
        name: &str,
        by: &ManagedBy,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Hands a group nobody manages to `by`; `false` if somebody manages it.
    async fn adopt_group(
        &self,
        realm: Uuid,
        name: &str,
        by: &ManagedBy,
        audit: AuditEntry,
    ) -> StoreResult<bool>;
    /// Deletes a group `by` manages without members; `false` if it has members or is not `by`'s.
    async fn delete_managed_group(
        &self,
        realm: Uuid,
        name: &str,
        by: &ManagedBy,
        audit: AuditEntry,
    ) -> StoreResult<bool>;

    /// Creates a profile field a manifest defines (`field.managed_by`); `Rejected` at 32.
    async fn create_managed_attribute(
        &self,
        realm: Uuid,
        field: &Attribute,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Changes a field to `field` (label, `managed_by`) if `before` manages it; a new type only
    /// while nobody has a value. `false` if not.
    async fn update_managed_attribute(
        &self,
        realm: Uuid,
        field: &Attribute,
        before: Option<&ManagedBy>,
        audit: AuditEntry,
    ) -> StoreResult<bool>;
    /// Deletes a field `by` manages that nobody has a value of; `false` if not.
    async fn delete_managed_attribute(
        &self,
        realm: Uuid,
        key: &str,
        by: &ManagedBy,
        audit: AuditEntry,
    ) -> StoreResult<bool>;

    /// What the last deployment of an environment could not apply, as JSON (an array).
    async fn directory_schema_warnings(
        &self,
        application: Uuid,
    ) -> StoreResult<Vec<(String, String)>>;
    /// Replaces them; an empty array removes them.
    async fn set_directory_schema_warnings(
        &self,
        application: Uuid,
        environment: &str,
        warnings: &str,
    ) -> StoreResult<()>;
}

fn owner(by: Option<&ManagedBy>) -> (Option<String>, Option<String>) {
    by.map_or((None, None), |m| {
        (Some(m.application.to_string()), Some(m.resource.clone()))
    })
}

/// Appends the audit entry and commits when a statement changed a row.
async fn finish(
    mut tx: crate::store::db::Tx,
    changed: u64,
    audit: AuditEntry,
) -> StoreResult<bool> {
    if changed == 0 {
        return Ok(false);
    }
    append_audit(&mut tx, audit).await?;
    tx.commit().await?;
    Ok(true)
}

#[async_trait]
impl DirectorySchemaStore for SqliteStore {
    async fn create_managed_role(&self, role: &Role, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let permissions = serde_json::to_string(&role.permissions)
            .map_err(|e| StoreError::Corrupt(e.to_string()))?;
        let (application, resource) = owner(role.managed_by.as_ref());
        let now = clock::format(clock::now());
        let inserted = sqlx::query(
            "INSERT INTO realm_roles (id, realm_id, name, description, kind, permissions, \
             manage_members, created_at, updated_at, managed_application, managed_resource) \
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8, ?9, ?10 \
             WHERE (SELECT COUNT(*) FROM realm_roles WHERE realm_id = ?2) < 100",
        )
        .bind(role.id.to_string())
        .bind(role.realm_id.to_string())
        .bind(&role.name)
        .bind(&role.description)
        .bind(role.kind)
        .bind(permissions)
        .bind(role.manage_members)
        .bind(now)
        .bind(application)
        .bind(resource)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?
        .rows_affected();
        if inserted == 0 {
            return Err(StoreError::Rejected("at most 100 roles in a directory"));
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn update_managed_role(
        &self,
        role: &Role,
        before: Option<&ManagedBy>,
        audit: AuditEntry,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin_write().await?;
        let permissions = serde_json::to_string(&role.permissions)
            .map_err(|e| StoreError::Corrupt(e.to_string()))?;
        let (application, resource) = owner(role.managed_by.as_ref());
        let (was_application, was_resource) = owner(before);
        // Statement text is built from the constants above.
        let sql = format!(
            "UPDATE realm_roles SET description = ?, kind = ?, permissions = ?, manage_members = ?, \
             managed_application = ?, managed_resource = ?, updated_at = ? \
             WHERE id = ? AND realm_id = ? AND {BEFORE} AND (kind = ? OR NOT {ROLE_HELD})"
        );
        let changed = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(&role.description)
            .bind(role.kind)
            .bind(permissions)
            .bind(role.manage_members)
            .bind(application)
            .bind(resource)
            .bind(clock::format(clock::now()))
            .bind(role.id.to_string())
            .bind(role.realm_id.to_string())
            .bind(was_application)
            .bind(was_resource)
            .bind(role.kind)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        finish(tx, changed, audit).await
    }

    async fn delete_managed_role(
        &self,
        realm: Uuid,
        role: Uuid,
        by: &ManagedBy,
        audit: AuditEntry,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin_write().await?;
        let (application, resource) = owner(Some(by));
        let sql = format!(
            "DELETE FROM realm_roles WHERE id = ? AND realm_id = ? AND {BEFORE} AND NOT {ROLE_HELD}"
        );
        let changed = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(role.to_string())
            .bind(realm.to_string())
            .bind(application)
            .bind(resource)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        finish(tx, changed, audit).await
    }

    async fn create_managed_group(
        &self,
        realm: Uuid,
        name: &str,
        by: &ManagedBy,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let (application, resource) = owner(Some(by));
        let inserted = sqlx::query(
            "INSERT INTO realm_groups (realm_id, name, managed_application, managed_resource) \
             SELECT ?1, ?2, ?3, ?4 WHERE (SELECT COUNT(*) FROM realm_groups WHERE realm_id = ?1) < 100",
        )
        .bind(realm.to_string())
        .bind(name)
        .bind(application)
        .bind(resource)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?
        .rows_affected();
        if inserted == 0 {
            return Err(StoreError::Rejected("at most 100 groups in a directory"));
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn adopt_group(
        &self,
        realm: Uuid,
        name: &str,
        by: &ManagedBy,
        audit: AuditEntry,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin_write().await?;
        let (application, resource) = owner(Some(by));
        let changed = sqlx::query(
            "UPDATE realm_groups SET managed_application = ?, managed_resource = ? \
             WHERE realm_id = ? AND name = ? AND managed_application IS NULL",
        )
        .bind(application)
        .bind(resource)
        .bind(realm.to_string())
        .bind(name)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        finish(tx, changed, audit).await
    }

    async fn delete_managed_group(
        &self,
        realm: Uuid,
        name: &str,
        by: &ManagedBy,
        audit: AuditEntry,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin_write().await?;
        let (application, resource) = owner(Some(by));
        let sql = format!(
            "DELETE FROM realm_groups WHERE realm_id = ? AND name = ? AND {BEFORE} AND NOT EXISTS \
             (SELECT 1 FROM realm_user_groups m WHERE m.realm_id = realm_groups.realm_id \
              AND m.name = realm_groups.name)"
        );
        let changed = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(realm.to_string())
            .bind(name)
            .bind(application)
            .bind(resource)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        finish(tx, changed, audit).await
    }

    async fn create_managed_attribute(
        &self,
        realm: Uuid,
        field: &Attribute,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let (application, resource) = owner(field.managed_by.as_ref());
        let inserted = sqlx::query(
            "INSERT INTO realm_attributes (realm_id, key, label, kind, managed_application, \
             managed_resource) SELECT ?1, ?2, ?3, ?4, ?5, ?6 \
             WHERE (SELECT COUNT(*) FROM realm_attributes WHERE realm_id = ?1) < 32",
        )
        .bind(realm.to_string())
        .bind(&field.key)
        .bind(&field.label)
        .bind(field.kind.as_str())
        .bind(application)
        .bind(resource)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?
        .rows_affected();
        if inserted == 0 {
            return Err(StoreError::Rejected("at most 32 attributes in a directory"));
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn update_managed_attribute(
        &self,
        realm: Uuid,
        field: &Attribute,
        before: Option<&ManagedBy>,
        audit: AuditEntry,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin_write().await?;
        let (application, resource) = owner(field.managed_by.as_ref());
        let (was_application, was_resource) = owner(before);
        let sql = format!(
            "UPDATE realm_attributes SET label = ?, kind = ?, managed_application = ?, \
             managed_resource = ? WHERE realm_id = ? AND key = ? AND {BEFORE} AND (kind = ? OR NOT \
             EXISTS (SELECT 1 FROM realm_user_attributes v WHERE v.realm_id = realm_attributes.realm_id \
             AND v.key = realm_attributes.key))"
        );
        let changed = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(&field.label)
            .bind(field.kind.as_str())
            .bind(application)
            .bind(resource)
            .bind(realm.to_string())
            .bind(&field.key)
            .bind(was_application)
            .bind(was_resource)
            .bind(field.kind.as_str())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        finish(tx, changed, audit).await
    }

    async fn delete_managed_attribute(
        &self,
        realm: Uuid,
        key: &str,
        by: &ManagedBy,
        audit: AuditEntry,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin_write().await?;
        let (application, resource) = owner(Some(by));
        let sql = format!(
            "DELETE FROM realm_attributes WHERE realm_id = ? AND key = ? AND {BEFORE} AND NOT EXISTS \
             (SELECT 1 FROM realm_user_attributes v WHERE v.realm_id = realm_attributes.realm_id \
              AND v.key = realm_attributes.key)"
        );
        let changed = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(realm.to_string())
            .bind(key)
            .bind(application)
            .bind(resource)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        finish(tx, changed, audit).await
    }

    async fn directory_schema_warnings(
        &self,
        application: Uuid,
    ) -> StoreResult<Vec<(String, String)>> {
        Ok(sqlx::query_as(
            "SELECT environment, warnings FROM directory_schema_warnings \
             WHERE application_id = ? ORDER BY environment",
        )
        .bind(application.to_string())
        .fetch_all(&self.pool)
        .await?)
    }

    async fn set_directory_schema_warnings(
        &self,
        application: Uuid,
        environment: &str,
        warnings: &str,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        if warnings == "[]" {
            sqlx::query(
                "DELETE FROM directory_schema_warnings WHERE application_id = ? AND environment = ?",
            )
            .bind(application.to_string())
            .bind(environment)
            .execute(&mut *tx)
            .await?;
        } else {
            sqlx::query(
                "INSERT INTO directory_schema_warnings (application_id, environment, warnings, \
                 updated_at) VALUES (?, ?, ?, ?) ON CONFLICT (application_id, environment) DO UPDATE \
                 SET warnings = excluded.warnings, updated_at = excluded.updated_at",
            )
            .bind(application.to_string())
            .bind(environment)
            .bind(warnings)
            .bind(clock::format(clock::now()))
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}
