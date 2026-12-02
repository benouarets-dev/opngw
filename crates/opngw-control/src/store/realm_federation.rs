use async_trait::async_trait;
use sqlx::{FromRow, Sqlite, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, map_conflict, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;
use crate::realm::federation::{Link, Provider};

/// A short-lived OpenID transaction associated with a browser and directory.
#[derive(Debug)]
pub struct FederationRequest {
    /// Upstream configuration.
    pub provider: Uuid,
    /// Downstream authorization request.
    pub request: Option<Uuid>,
    /// Upstream ID token nonce.
    pub nonce: String,
    /// PKCE verifier.
    pub verifier: String,
    /// Optional encrypted invitation link for the return to the local directory.
    pub invitation: Option<Vec<u8>>,
    /// Expiration.
    pub expires_at: OffsetDateTime,
}

/// Persistence for upstream providers, identities, and authorization transactions.
#[async_trait]
pub trait RealmFederationStore: Send + Sync + std::fmt::Debug {
    /// Upstream providers configured in a realm.
    async fn providers(&self, realm: Uuid) -> StoreResult<Vec<Provider>>;
    /// Provider with its sealed client secret.
    async fn provider(
        &self,
        realm: Uuid,
        id: Uuid,
    ) -> StoreResult<Option<(Provider, Option<Vec<u8>>)>>;
    /// Registers a provider.
    async fn create_provider(
        &self,
        realm: Uuid,
        config: &Provider,
        sealed: Option<&[u8]>,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deletes a provider, transactions and linked identities.
    async fn delete_provider(
        &self,
        realm: Uuid,
        provider: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Lists upstream identities linked to a person.
    async fn federation_links(&self, realm: Uuid, user: Uuid) -> StoreResult<Vec<Link>>;
    /// Associates an explicitly confirmed subject with a local user.
    async fn link_federation(
        &self,
        realm: Uuid,
        user: Uuid,
        link: &Link,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Removes the external identity of a local user.
    async fn unlink_federation(
        &self,
        realm: Uuid,
        user: Uuid,
        provider: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Resolves a linked account, or atomically registers a verified new account.
    async fn federated_user(
        &self,
        realm: Uuid,
        link: &Link,
        new: Option<(&str, &str)>,
    ) -> StoreResult<Option<Uuid>>;
    /// Stores a pending browser authorization.
    async fn start_federation(
        &self,
        realm: Uuid,
        state_hash: &[u8],
        browser_hash: &[u8],
        request: &FederationRequest,
    ) -> StoreResult<()>;
    /// Takes a pending authorization belonging to this browser once.
    async fn take_federation(
        &self,
        realm: Uuid,
        state_hash: &[u8],
        browser_hash: &[u8],
    ) -> StoreResult<Option<FederationRequest>>;
}

#[derive(FromRow)]
struct FederationRow {
    provider_id: String,
    request_id: Option<String>,
    nonce: String,
    verifier: String,
    invitation: Option<Vec<u8>>,
    expires_at: String,
}

#[derive(FromRow)]
struct ProviderRow {
    id: String,
    name: String,
    issuer: String,
    client_id: String,
    sign_up: bool,
    client_secret: Option<Vec<u8>>,
}

impl ProviderRow {
    fn read(self) -> StoreResult<(Provider, Option<Vec<u8>>)> {
        Ok((
            Provider {
                id: uuid(&self.id)?,
                name: self.name,
                issuer: self.issuer,
                client_id: self.client_id,
                sign_up: self.sign_up,
            },
            self.client_secret,
        ))
    }
}

async fn end_sessions(tx: &mut Transaction<'_, Sqlite>, user: &str) -> StoreResult<()> {
    for sql in [
        "DELETE FROM realm_grants WHERE user_id = ? AND method IN ('federated', 'federated_totp')",
        "DELETE FROM realm_sessions WHERE user_id = ? AND method IN ('federated', 'federated_totp')",
    ] {
        sqlx::query(sql).bind(user).execute(&mut **tx).await?;
    }
    Ok(())
}

#[async_trait]
impl RealmFederationStore for SqliteStore {
    async fn providers(&self, realm: Uuid) -> StoreResult<Vec<Provider>> {
        let rows: Vec<ProviderRow> = sqlx::query_as(
            "SELECT id, name, issuer, client_id, sign_up, NULL AS client_secret \
             FROM realm_providers WHERE realm_id = ? ORDER BY name, id",
        )
        .bind(realm.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|row| row.read().map(|(provider, _)| provider))
            .collect()
    }

    async fn provider(
        &self,
        realm: Uuid,
        id: Uuid,
    ) -> StoreResult<Option<(Provider, Option<Vec<u8>>)>> {
        let row: Option<ProviderRow> = sqlx::query_as(
            "SELECT id, name, issuer, client_id, sign_up, client_secret FROM realm_providers \
             WHERE realm_id = ? AND id = ?",
        )
        .bind(realm.to_string())
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(ProviderRow::read).transpose()
    }

    async fn create_provider(
        &self,
        realm: Uuid,
        config: &Provider,
        sealed: Option<&[u8]>,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let count = sqlx::query(
            "INSERT INTO realm_providers (realm_id, id, name, issuer, client_id, sign_up, client_secret) \
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7 \
             WHERE (SELECT COUNT(*) FROM realm_providers WHERE realm_id = ?1) < 12",
        ).bind(realm.to_string()).bind(config.id.to_string()).bind(&config.name).bind(&config.issuer)
            .bind(&config.client_id).bind(config.sign_up).bind(sealed)
            .execute(&mut *tx).await.map_err(map_conflict)?.rows_affected();
        if count == 0 {
            return Err(StoreError::Rejected("at most 12 providers in a directory"));
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_provider(
        &self,
        realm: Uuid,
        provider: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let realm = realm.to_string();
        let provider = provider.to_string();
        let users: Vec<String> = sqlx::query_scalar(
            "SELECT user_id FROM realm_federated_identities WHERE realm_id = ? AND provider_id = ?",
        )
        .bind(&realm)
        .bind(&provider)
        .fetch_all(&mut *tx)
        .await?;
        let removed = sqlx::query("DELETE FROM realm_providers WHERE realm_id = ? AND id = ?")
            .bind(realm)
            .bind(provider)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if removed == 0 {
            return Err(StoreError::NotFound);
        }
        for user in users {
            end_sessions(&mut tx, &user).await?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn federation_links(&self, realm: Uuid, user: Uuid) -> StoreResult<Vec<Link>> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT provider_id, subject FROM realm_federated_identities \
             WHERE realm_id = ? AND user_id = ? ORDER BY provider_id",
        )
        .bind(realm.to_string())
        .bind(user.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(id, subject)| {
                Ok(Link {
                    provider: uuid(&id)?,
                    subject,
                })
            })
            .collect()
    }

    async fn link_federation(
        &self,
        realm: Uuid,
        user: Uuid,
        link: &Link,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let saved = sqlx::query("INSERT INTO realm_federated_identities (realm_id, user_id, provider_id, subject) \
                     VALUES (?, ?, ?, ?) ON CONFLICT (provider_id, subject) DO UPDATE SET user_id = excluded.user_id \
                     WHERE realm_federated_identities.user_id = excluded.user_id")
            .bind(realm.to_string()).bind(user.to_string()).bind(link.provider.to_string())
            .bind(&link.subject).execute(&mut *tx).await.map_err(map_conflict)?.rows_affected();
        if saved == 0 {
            return Err(StoreError::Conflict);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn unlink_federation(
        &self,
        realm: Uuid,
        user: Uuid,
        provider: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let user = user.to_string();
        let removed = sqlx::query(
            "DELETE FROM realm_federated_identities WHERE realm_id = ? AND user_id = ? AND provider_id = ?",
        ).bind(realm.to_string()).bind(&user).bind(provider.to_string())
            .execute(&mut *tx).await?.rows_affected();
        if removed == 0 {
            return Err(StoreError::NotFound);
        }
        end_sessions(&mut tx, &user).await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn federated_user(
        &self,
        realm: Uuid,
        link: &Link,
        new: Option<(&str, &str)>,
    ) -> StoreResult<Option<Uuid>> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let realm = realm.to_string();
        let provider = link.provider.to_string();
        let existing: Option<String> = sqlx::query_scalar(
            "SELECT user_id FROM realm_federated_identities \
             WHERE realm_id = ? AND provider_id = ? AND subject = ?",
        )
        .bind(&realm)
        .bind(&provider)
        .bind(&link.subject)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(existing) = existing {
            return Ok(Some(uuid(&existing)?));
        }
        let Some((email, name)) = new else {
            return Ok(None);
        };
        let user = Uuid::now_v7();
        let now = clock::format(clock::now());
        let rows = sqlx::query(
            "INSERT INTO realm_users (realm_id, id, email, email_verified, display_name, created_at, updated_at) \
             SELECT r.id, ?3, ?4, TRUE, ?5, ?6, ?6 FROM realms r \
             JOIN realm_providers p ON p.realm_id = r.id \
             WHERE r.id = ?1 AND p.id = ?2 AND r.sign_up AND p.sign_up \
             ON CONFLICT (realm_id, email) DO NOTHING",
        ).bind(&realm).bind(&provider).bind(user.to_string()).bind(email).bind(name).bind(now)
            .execute(&mut *tx).await?.rows_affected();
        if rows == 0 {
            return Ok(None);
        }
        sqlx::query(
            "INSERT INTO realm_federated_identities (realm_id, provider_id, subject, user_id) \
                     VALUES (?, ?, ?, ?)",
        )
        .bind(realm)
        .bind(provider)
        .bind(&link.subject)
        .bind(user.to_string())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(user))
    }

    async fn start_federation(
        &self,
        realm: Uuid,
        state_hash: &[u8],
        browser_hash: &[u8],
        request: &FederationRequest,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query("DELETE FROM realm_federation_requests WHERE expires_at <= ?")
            .bind(clock::format(clock::now()))
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO realm_federation_requests \
                     (realm_id, provider_id, state_hash, browser_hash, request_id, nonce, verifier, invitation, expires_at) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
            .bind(realm.to_string()).bind(request.provider.to_string()).bind(state_hash).bind(browser_hash)
            .bind(request.request.map(|id| id.to_string())).bind(&request.nonce).bind(&request.verifier)
            .bind(&request.invitation).bind(clock::format(request.expires_at)).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn take_federation(
        &self,
        realm: Uuid,
        state_hash: &[u8],
        browser_hash: &[u8],
    ) -> StoreResult<Option<FederationRequest>> {
        let row: Option<FederationRow> = sqlx::query_as(
            "DELETE FROM realm_federation_requests WHERE realm_id = ? AND state_hash = ? \
             AND browser_hash = ? AND expires_at > ? \
             RETURNING provider_id, request_id, nonce, verifier, invitation, expires_at",
        )
        .bind(realm.to_string())
        .bind(state_hash)
        .bind(browser_hash)
        .bind(clock::format(clock::now()))
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| {
            Ok(FederationRequest {
                provider: uuid(&row.provider_id)?,
                request: row.request_id.as_deref().map(uuid).transpose()?,
                nonce: row.nonce,
                verifier: row.verifier,
                invitation: row.invitation,
                expires_at: ts(&row.expires_at)?,
            })
        })
        .transpose()
    }
}
