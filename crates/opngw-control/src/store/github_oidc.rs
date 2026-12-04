//! Deploys from GitHub Actions without stored secrets (ADR-0113): an application's trust rules,
//! the deploy tokens exchanged for GitHub's OIDC ID tokens, and the IDs of exchanged ID tokens.

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, map_conflict, opt_ts, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// Trust rules an application has at most.
pub const MAX_TRUSTS: i64 = 20;

/// A trust rule: ID tokens whose `sub` matches `subject` get deploy tokens of the application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubTrust {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub application_id: Uuid,
    /// `owner/name`, lower case.
    pub repository: String,
    /// Pattern of the `sub` claim (`*` matches within one `:`-separated part).
    pub subject: String,
    /// Environments a push token may deploy; empty: every one but previews.
    pub environments: Vec<String>,
    /// GitHub's repository id, pinned at the first exchange.
    pub repository_id: Option<String>,
    /// GitHub's id of the repository owner, pinned at the first exchange.
    pub owner_id: Option<String>,
    /// The person the tokens act as.
    pub created_by: Uuid,
    pub created_at: OffsetDateTime,
    pub last_used_at: Option<OffsetDateTime>,
}

/// An exchanged deploy token (the secret is stored as its SHA-256).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubDeployToken {
    pub token_hash: Vec<u8>,
    pub trust_id: Uuid,
    pub tenant_id: Uuid,
    pub application_id: Uuid,
    /// Pull request number of a preview token.
    pub preview: Option<u64>,
    /// The checked claims, as JSON.
    pub claims: serde_json::Value,
    pub expires_at: OffsetDateTime,
    pub created_at: OffsetDateTime,
}

/// What an exchange stores.
#[derive(Debug, Clone)]
pub struct Exchange<'a> {
    /// `jti` of the ID token and when it stops being valid.
    pub jti: (&'a str, OffsetDateTime),
    /// The repository and owner ids of the ID token (pinned on the rule's first use).
    pub ids: (&'a str, &'a str),
    pub token: &'a GithubDeployToken,
}

/// Why an exchange was refused by the store.
#[derive(Debug, PartialEq, Eq)]
pub enum ExchangeRefusal {
    /// The ID token was exchanged before.
    Replayed,
    /// The rule is pinned to another repository or owner id.
    OtherRepository,
}

/// Persistence of GitHub deploy trusts and tokens.
#[async_trait]
pub trait GithubTrustStore: Send + Sync + std::fmt::Debug {
    /// The application's trust rules, oldest first.
    async fn github_trusts(&self, application: Uuid) -> StoreResult<Vec<GithubTrust>>;
    /// Adds a rule; `Conflict` when the application has one with that subject, `Rejected` when
    /// it has [`MAX_TRUSTS`].
    async fn add_github_trust(&self, trust: &GithubTrust, audit: AuditEntry) -> StoreResult<()>;
    /// Removes a rule and its tokens; `NotFound` when the application has no such rule.
    async fn delete_github_trust(
        &self,
        application: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Records an exchange in one transaction: the ID token's `jti`, the repository pin, the
    /// rule's use, the deploy token and the audit entry. Expired `jti`s and tokens are deleted.
    async fn exchange_github_token(
        &self,
        exchange: &Exchange<'_>,
        audit: AuditEntry,
    ) -> StoreResult<Result<(), ExchangeRefusal>>;
    /// A deploy token by the hash of its secret, unless expired.
    async fn github_deploy_token(&self, hash: &[u8]) -> StoreResult<Option<GithubDeployToken>>;
    /// A rule by id.
    async fn github_trust(&self, id: Uuid) -> StoreResult<Option<GithubTrust>>;
    /// The tenant of an application, if it exists.
    async fn application_tenant(&self, application: Uuid) -> StoreResult<Option<Uuid>>;
}

type TrustRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    String,
    String,
    Option<String>,
);

const TRUST_COLUMNS: &str = "id, tenant_id, application_id, repository, subject, environments, \
     repository_id, owner_id, created_by, created_at, last_used_at";

fn trust(row: TrustRow) -> StoreResult<GithubTrust> {
    let (id, tenant, app, repository, subject, envs, repo_id, owner_id, by, created, used) = row;
    Ok(GithubTrust {
        id: uuid(&id)?,
        tenant_id: uuid(&tenant)?,
        application_id: uuid(&app)?,
        repository,
        subject,
        environments: serde_json::from_str(&envs)
            .map_err(|e| StoreError::Corrupt(format!("github_deploy_trusts.environments: {e}")))?,
        repository_id: repo_id,
        owner_id,
        created_by: uuid(&by)?,
        created_at: ts(&created)?,
        last_used_at: opt_ts(used.as_deref())?,
    })
}

#[async_trait]
impl GithubTrustStore for SqliteStore {
    async fn github_trusts(&self, application: Uuid) -> StoreResult<Vec<GithubTrust>> {
        let rows: Vec<TrustRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {TRUST_COLUMNS} FROM github_deploy_trusts WHERE application_id = ? \
             ORDER BY created_at, id"
        )))
        .bind(application.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(trust).collect()
    }

    async fn application_tenant(&self, application: Uuid) -> StoreResult<Option<Uuid>> {
        let tenant: Option<String> =
            sqlx::query_scalar("SELECT tenant_id FROM applications WHERE id = ?")
                .bind(application.to_string())
                .fetch_optional(&self.pool)
                .await?;
        tenant.as_deref().map(uuid).transpose()
    }

    async fn github_trust(&self, id: Uuid) -> StoreResult<Option<GithubTrust>> {
        let row: Option<TrustRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {TRUST_COLUMNS} FROM github_deploy_trusts WHERE id = ?"
        )))
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(trust).transpose()
    }

    async fn add_github_trust(&self, t: &GithubTrust, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM github_deploy_trusts WHERE application_id = ?",
        )
        .bind(t.application_id.to_string())
        .fetch_one(&mut *tx)
        .await?;
        if count >= MAX_TRUSTS {
            return Err(StoreError::Rejected(
                "an application has at most 20 trust rules",
            ));
        }
        sqlx::query(
            "INSERT INTO github_deploy_trusts (id, tenant_id, application_id, repository, \
             subject, environments, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(t.id.to_string())
        .bind(t.tenant_id.to_string())
        .bind(t.application_id.to_string())
        .bind(&t.repository)
        .bind(&t.subject)
        .bind(serde_json::to_string(&t.environments).unwrap_or_else(|_| "[]".into()))
        .bind(t.created_by.to_string())
        .bind(clock::format(t.created_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_github_trust(
        &self,
        application: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let deleted =
            sqlx::query("DELETE FROM github_deploy_trusts WHERE id = ? AND application_id = ?")
                .bind(id.to_string())
                .bind(application.to_string())
                .execute(&mut *tx)
                .await?
                .rows_affected();
        if deleted == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn exchange_github_token(
        &self,
        e: &Exchange<'_>,
        audit: AuditEntry,
    ) -> StoreResult<Result<(), ExchangeRefusal>> {
        let now = clock::format(clock::now());
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query("DELETE FROM github_oidc_jtis WHERE expires_at < ?")
            .bind(&now)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM github_deploy_tokens WHERE expires_at < ?")
            .bind(&now)
            .execute(&mut *tx)
            .await?;
        let fresh = sqlx::query(
            "INSERT INTO github_oidc_jtis (jti, expires_at) VALUES (?, ?) \
             ON CONFLICT (jti) DO NOTHING",
        )
        .bind(e.jti.0)
        .bind(clock::format(e.jti.1))
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if fresh == 0 {
            return Ok(Err(ExchangeRefusal::Replayed));
        }
        let trust = e.token.trust_id.to_string();
        let pinned: Option<(Option<String>, Option<String>)> =
            sqlx::query_as("SELECT repository_id, owner_id FROM github_deploy_trusts WHERE id = ?")
                .bind(&trust)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((repository_id, owner_id)) = pinned else {
            return Err(StoreError::NotFound);
        };
        let (repo, owner) = e.ids;
        if repository_id.as_deref().is_some_and(|r| r != repo)
            || owner_id.as_deref().is_some_and(|o| o != owner)
        {
            // Keeps the jti: the same ID token is never tried twice.
            tx.commit().await?;
            return Ok(Err(ExchangeRefusal::OtherRepository));
        }
        sqlx::query(
            "UPDATE github_deploy_trusts SET repository_id = ?, owner_id = ?, last_used_at = ? \
             WHERE id = ?",
        )
        .bind(repo)
        .bind(owner)
        .bind(&now)
        .bind(&trust)
        .execute(&mut *tx)
        .await?;
        let t = e.token;
        sqlx::query(
            "INSERT INTO github_deploy_tokens (token_hash, trust_id, tenant_id, application_id, \
             preview, claims, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&t.token_hash)
        .bind(&trust)
        .bind(t.tenant_id.to_string())
        .bind(t.application_id.to_string())
        .bind(t.preview.and_then(|n| i64::try_from(n).ok()))
        .bind(t.claims.to_string())
        .bind(clock::format(t.expires_at))
        .bind(clock::format(t.created_at))
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(Ok(()))
    }

    async fn github_deploy_token(&self, hash: &[u8]) -> StoreResult<Option<GithubDeployToken>> {
        type Row = (String, String, String, Option<i64>, String, String, String);
        let row: Option<Row> = sqlx::query_as(
            "SELECT trust_id, tenant_id, application_id, preview, claims, expires_at, created_at \
             FROM github_deploy_tokens WHERE token_hash = ?",
        )
        .bind(hash)
        .fetch_optional(&self.pool)
        .await?;
        let Some((trust, tenant, app, preview, claims, expires, created)) = row else {
            return Ok(None);
        };
        let expires_at = ts(&expires)?;
        if expires_at <= clock::now() {
            return Ok(None);
        }
        Ok(Some(GithubDeployToken {
            token_hash: hash.to_vec(),
            trust_id: uuid(&trust)?,
            tenant_id: uuid(&tenant)?,
            application_id: uuid(&app)?,
            preview: preview.and_then(|n| u64::try_from(n).ok()),
            claims: serde_json::from_str(&claims)
                .map_err(|e| StoreError::Corrupt(format!("github_deploy_tokens.claims: {e}")))?,
            expires_at,
            created_at: ts(&created)?,
        }))
    }
}
