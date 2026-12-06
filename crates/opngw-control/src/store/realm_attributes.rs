use async_trait::async_trait;
use uuid::Uuid;

use super::sqlite::append_audit;
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::realm::attributes::{Attribute, AttributeKind, AttributeValues};
use crate::realm::org::ManagedBy;

/// The type of a stored definition.
pub(super) fn attribute_kind(kind: &str) -> StoreResult<AttributeKind> {
    match kind {
        "text" => Ok(AttributeKind::Text),
        "integer" => Ok(AttributeKind::Integer),
        "boolean" => Ok(AttributeKind::Boolean),
        _ => Err(StoreError::Corrupt("unknown attribute type".into())),
    }
}

/// Persistence of directory-defined profile fields.
#[async_trait]
pub trait RealmAttributeStore: Send + Sync + std::fmt::Debug {
    /// Lists the definitions of this directory.
    async fn realm_attributes(&self, realm: Uuid) -> StoreResult<Vec<Attribute>>;
    /// Creates a definition or changes its label.
    async fn save_realm_attribute(
        &self,
        realm: Uuid,
        field: &Attribute,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Removes a definition and its values.
    async fn delete_realm_attribute(
        &self,
        realm: Uuid,
        key: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Reads one person's values.
    async fn realm_user_attributes(&self, realm: Uuid, user: Uuid) -> StoreResult<AttributeValues>;
    /// Replaces a person's values atomically under the current schema.
    async fn set_realm_user_attributes(
        &self,
        realm: Uuid,
        user: Uuid,
        values: &AttributeValues,
        audit: AuditEntry,
    ) -> StoreResult<()>;
}

#[async_trait]
impl RealmAttributeStore for SqliteStore {
    async fn realm_attributes(&self, realm: Uuid) -> StoreResult<Vec<Attribute>> {
        let rows: Vec<(String, String, String, Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT key, label, kind, managed_application, managed_resource FROM realm_attributes \
             WHERE realm_id = ? ORDER BY key",
        )
        .bind(realm.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(key, label, kind, application, resource)| {
                Ok(Attribute {
                    key,
                    label,
                    kind: attribute_kind(&kind)?,
                    managed_by: ManagedBy::from_columns(application, resource),
                })
            })
            .collect()
    }

    async fn save_realm_attribute(
        &self,
        realm: Uuid,
        field: &Attribute,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let saved = sqlx::query(
            "INSERT INTO realm_attributes (realm_id, key, label, kind) SELECT ?1, ?2, ?3, ?4 \
             WHERE EXISTS (SELECT 1 FROM realm_attributes WHERE realm_id = ?1 AND key = ?2) \
                OR (SELECT COUNT(*) FROM realm_attributes WHERE realm_id = ?1) < 32 \
             ON CONFLICT (realm_id, key) DO UPDATE SET label = excluded.label \
             WHERE realm_attributes.kind = excluded.kind AND realm_attributes.managed_application IS NULL",
        )
        .bind(realm.to_string())
        .bind(&field.key)
        .bind(&field.label)
        .bind(field.kind.as_str())
        .execute(&mut *tx)
        .await?;
        if saved.rows_affected() == 0 {
            return Err(StoreError::Rejected(
                "the directory has 32 attributes or the type changed",
            ));
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_realm_attribute(
        &self,
        realm: Uuid,
        key: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let removed = sqlx::query(
            "DELETE FROM realm_attributes WHERE realm_id = ? AND key = ? AND managed_application IS NULL",
        )
            .bind(realm.to_string())
            .bind(key)
            .execute(&mut *tx)
            .await?;
        if removed.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn realm_user_attributes(&self, realm: Uuid, user: Uuid) -> StoreResult<AttributeValues> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT key, value FROM realm_user_attributes WHERE realm_id = ? AND user_id = ?",
        )
        .bind(realm.to_string())
        .bind(user.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(key, value)| {
                let value =
                    serde_json::from_str(&value).map_err(|e| StoreError::Corrupt(e.to_string()))?;
                Ok((key, value))
            })
            .collect()
    }

    async fn set_realm_user_attributes(
        &self,
        realm: Uuid,
        user: Uuid,
        values: &AttributeValues,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let realm = realm.to_string();
        let user = user.to_string();
        let exists: bool = sqlx::query_scalar::<_, crate::store::db::Flag>(
            "SELECT EXISTS (SELECT 1 FROM realm_users WHERE realm_id = ? AND id = ?)",
        )
        .bind(&realm)
        .bind(&user)
        .fetch_one(&mut *tx)
        .await?
        .0;
        if !exists {
            return Err(StoreError::NotFound);
        }
        sqlx::query("DELETE FROM realm_user_attributes WHERE realm_id = ? AND user_id = ?")
            .bind(&realm)
            .bind(&user)
            .execute(&mut *tx)
            .await?;
        for (key, value) in values {
            let value_json =
                serde_json::to_string(value).map_err(|e| StoreError::Invalid(e.to_string()))?;
            let saved = sqlx::query(
                "INSERT INTO realm_user_attributes (realm_id, user_id, key, kind, value) \
                 SELECT realm_id, ?2, key, kind, ?5 FROM realm_attributes \
                 WHERE realm_id = ?1 AND key = ?3 AND kind = ?4",
            )
            .bind(&realm)
            .bind(&user)
            .bind(key)
            .bind(value.kind().as_str())
            .bind(value_json)
            .execute(&mut *tx)
            .await?;
            if saved.rows_affected() == 0 {
                return Err(StoreError::Invalid(format!(
                    "attribute {key:?} has no matching definition"
                )));
            }
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }
}
