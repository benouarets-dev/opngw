//! API versions of `api` components (ADR-0082 addendum 2026-12-06, migration 0186): every
//! `info.version` of a component's OpenAPI document that went live in an environment.

use async_trait::async_trait;
use serde::Serialize;
use sqlx::FromRow;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::{SqliteStore, StoreResult};
use crate::clock;

/// The version name of a document without `info.version`.
pub const UNVERSIONED: &str = "unversioned";

/// One version of a component's API in one environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema, FromRow)]
pub struct ApiVersion {
    pub environment: String,
    pub component: String,
    /// `info.version` of the document (`unversioned` without one).
    pub version: String,
    /// `info.title` of the newest document of this version.
    pub title: String,
    /// SHA-256 (hex) of the newest document of this version.
    pub digest: String,
    /// The newest deployment that carried this version; its document is the reference.
    #[schema(value_type = String)]
    pub deployment_id: String,
    /// Different documents deployed under this version (more than 1: the contract changed
    /// without a new version).
    pub revisions: i64,
    /// RFC 3339: first and newest deployment that went live with it.
    pub first_deployed_at: String,
    pub last_deployed_at: String,
}

/// Version and title of an OpenAPI document (JSON).
#[must_use]
pub fn version_of(document: &str) -> (String, String) {
    let info = serde_json::from_str::<serde_json::Value>(document)
        .ok()
        .and_then(|d| d.get("info").cloned())
        .unwrap_or_default();
    let text = |key: &str, max: usize| {
        info.get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(|v| v.chars().take(max).collect::<String>())
    };
    (
        text("version", 64).unwrap_or_else(|| UNVERSIONED.to_owned()),
        text("title", 200).unwrap_or_default(),
    )
}

fn digest(document: &str) -> String {
    use std::fmt::Write as _;
    let hash = ring::digest::digest(&ring::digest::SHA256, document.as_bytes());
    hash.as_ref().iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

#[async_trait]
pub trait ApiVersionStore: Send + Sync + std::fmt::Debug {
    /// Records the API versions of a deployment that went live at `now`: each OpenAPI document it
    /// carries becomes (or renews) the version named by its `info.version` in the deployment's
    /// environment. Recording a deployment again changes nothing; returns the versions written.
    async fn record_api_versions(
        &self,
        deployment: Uuid,
        now: OffsetDateTime,
    ) -> StoreResult<usize>;
    /// Versions of an application's APIs, optionally of one environment and component, newest
    /// deployment first, and how many match.
    async fn api_versions(
        &self,
        application: Uuid,
        (environment, component): (Option<&str>, Option<&str>),
        (offset, limit): (i64, i64),
    ) -> StoreResult<(Vec<ApiVersion>, i64)>;
    /// The document of one version: the one of the newest deployment that carried it.
    async fn api_version_document(
        &self,
        application: Uuid,
        (environment, component, version): (&str, &str, &str),
    ) -> StoreResult<Option<String>>;
}

#[async_trait]
impl ApiVersionStore for SqliteStore {
    async fn record_api_versions(
        &self,
        deployment: Uuid,
        now: OffsetDateTime,
    ) -> StoreResult<usize> {
        let id = deployment.to_string();
        let mut tx = self.pool.begin_write().await?;
        let recorded: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM application_api_versions WHERE deployment_id = ?")
                .bind(&id)
                .fetch_optional(&mut *tx)
                .await?;
        let owner: Option<(String, String)> = sqlx::query_as(
            "SELECT application_id, environment FROM application_deployments WHERE id = ?",
        )
        .bind(&id)
        .fetch_optional(&mut *tx)
        .await?;
        let (Some((application, environment)), None) = (owner, recorded) else {
            return Ok(0);
        };
        let documents: Vec<(String, String)> = sqlx::query_as(
            "SELECT component, document FROM application_openapi WHERE deployment_id = ? \
             ORDER BY component",
        )
        .bind(&id)
        .fetch_all(&mut *tx)
        .await?;
        let at = clock::format(now);
        for (component, document) in &documents {
            let (version, title) = version_of(document);
            sqlx::query(
                "INSERT INTO application_api_versions (application_id, environment, component, \
                 version, title, digest, deployment_id, revisions, first_deployed_at, \
                 last_deployed_at) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?) \
                 ON CONFLICT (application_id, environment, component, version) DO UPDATE SET \
                 revisions = application_api_versions.revisions + CASE \
                 WHEN application_api_versions.digest = excluded.digest THEN 0 ELSE 1 END, \
                 title = excluded.title, digest = excluded.digest, \
                 deployment_id = excluded.deployment_id, \
                 last_deployed_at = excluded.last_deployed_at",
            )
            .bind(&application)
            .bind(&environment)
            .bind(component)
            .bind(&version)
            .bind(&title)
            .bind(digest(document))
            .bind(&id)
            .bind(&at)
            .bind(&at)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(documents.len())
    }

    async fn api_versions(
        &self,
        application: Uuid,
        (environment, component): (Option<&str>, Option<&str>),
        (offset, limit): (i64, i64),
    ) -> StoreResult<(Vec<ApiVersion>, i64)> {
        let filter = "application_id = ? AND (? IS NULL OR environment = ?) \
                      AND (? IS NULL OR component = ?)";
        let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) FROM application_api_versions WHERE {filter}"
        )))
        .bind(application.to_string())
        .bind(environment)
        .bind(environment)
        .bind(component)
        .bind(component)
        .fetch_one(&self.pool)
        .await?;
        let rows: Vec<ApiVersion> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT environment, component, version, title, digest, deployment_id, revisions, \
             first_deployed_at, last_deployed_at FROM application_api_versions WHERE {filter} \
             ORDER BY last_deployed_at DESC, environment, component, version LIMIT ? OFFSET ?"
        )))
        .bind(application.to_string())
        .bind(environment)
        .bind(environment)
        .bind(component)
        .bind(component)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        Ok((rows, total))
    }

    async fn api_version_document(
        &self,
        application: Uuid,
        (environment, component, version): (&str, &str, &str),
    ) -> StoreResult<Option<String>> {
        Ok(sqlx::query_scalar(
            "SELECT o.document FROM application_api_versions v JOIN application_openapi o \
             ON o.deployment_id = v.deployment_id AND o.component = v.component \
             WHERE v.application_id = ? AND v.environment = ? AND v.component = ? \
             AND v.version = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(component)
        .bind(version)
        .fetch_optional(&self.pool)
        .await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_and_titles_come_from_info() {
        assert_eq!(
            version_of(r#"{"info":{"title":" Shop ","version":"2.1.0"}}"#),
            ("2.1.0".to_owned(), "Shop".to_owned())
        );
        assert_eq!(
            version_of(r#"{"info":{"version":""}}"#),
            (UNVERSIONED.to_owned(), String::new())
        );
        assert_eq!(version_of("not json").0, UNVERSIONED);
    }
}
