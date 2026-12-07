//! The object hosts the runners report (ADR-0121 §16): workerd's host of an environment and the
//! class hosts of its container components.

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{ts, uuid};
use super::{SqliteStore, StoreResult};
use crate::clock;

/// One object host as its runner last reported it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectHost {
    pub application: Uuid,
    pub environment: String,
    /// The component of a class host; `None` for workerd's object host.
    pub component: Option<String>,
    pub node: Uuid,
    /// `isolate` or `container`.
    pub runtime: String,
    /// `starting`, `running`, `asleep`, `stopped` or `failed`.
    pub state: String,
    pub language: Option<String>,
    pub sdk_version: Option<String>,
    pub classes: Vec<String>,
    pub message: Option<String>,
    pub updated_at: OffsetDateTime,
}

#[async_trait]
pub trait ObjectHostStore: Send + Sync + std::fmt::Debug {
    /// Replaces the object hosts a runner reported (an empty list removes its rows). Hosts of
    /// applications that no longer exist are left out.
    async fn report_object_hosts(&self, node: Uuid, hosts: &[ObjectHost]) -> StoreResult<()>;
    /// The language each class host component of an application reported, in any environment
    /// (the newest report wins).
    async fn object_host_languages(
        &self,
        application: Uuid,
    ) -> StoreResult<std::collections::BTreeMap<String, String>>;
    /// The object hosts of an environment, workerd's first, then by component.
    async fn object_hosts(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Vec<ObjectHost>>;
}

type HostRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    String,
    Option<String>,
    String,
);

fn host_row(
    (
        application,
        environment,
        component,
        node,
        runtime,
        state,
        language,
        sdk,
        classes,
        message,
        updated,
    ): HostRow,
) -> StoreResult<ObjectHost> {
    Ok(ObjectHost {
        application: uuid(&application)?,
        environment,
        component: (!component.is_empty()).then_some(component),
        node: uuid(&node)?,
        runtime,
        state,
        language,
        sdk_version: sdk,
        classes: serde_json::from_str(&classes).unwrap_or_default(),
        message,
        updated_at: ts(&updated)?,
    })
}

#[async_trait]
impl ObjectHostStore for SqliteStore {
    async fn report_object_hosts(&self, node: Uuid, hosts: &[ObjectHost]) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query("DELETE FROM object_hosts WHERE node_id = ?")
            .bind(node.to_string())
            .execute(&mut *tx)
            .await?;
        for host in hosts {
            sqlx::query(
                "INSERT INTO object_hosts (application_id, environment, component, node_id, \
                 runtime, state, language, sdk_version, classes, message, updated_at) \
                 SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? \
                 WHERE EXISTS (SELECT 1 FROM applications WHERE id = ?) \
                 ON CONFLICT (application_id, environment, component) DO UPDATE SET \
                 node_id = excluded.node_id, runtime = excluded.runtime, state = excluded.state, \
                 language = excluded.language, sdk_version = excluded.sdk_version, \
                 classes = excluded.classes, message = excluded.message, \
                 updated_at = excluded.updated_at",
            )
            .bind(host.application.to_string())
            .bind(&host.environment)
            .bind(host.component.as_deref().unwrap_or(""))
            .bind(node.to_string())
            .bind(&host.runtime)
            .bind(&host.state)
            .bind(host.language.as_deref())
            .bind(host.sdk_version.as_deref())
            .bind(serde_json::to_string(&host.classes).unwrap_or_else(|_| "[]".into()))
            .bind(host.message.as_deref())
            .bind(clock::format(host.updated_at))
            .bind(host.application.to_string())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn object_host_languages(
        &self,
        application: Uuid,
    ) -> StoreResult<std::collections::BTreeMap<String, String>> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT component, language FROM object_hosts WHERE application_id = ? \
             AND component <> '' AND language IS NOT NULL ORDER BY updated_at",
        )
        .bind(application.to_string())
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().collect())
    }

    async fn object_hosts(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Vec<ObjectHost>> {
        let rows: Vec<HostRow> = sqlx::query_as(
            "SELECT application_id, environment, component, node_id, runtime, state, language, \
             sdk_version, classes, message, updated_at FROM object_hosts \
             WHERE application_id = ? AND environment = ? ORDER BY component",
        )
        .bind(application.to_string())
        .bind(environment)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(host_row).collect()
    }
}
