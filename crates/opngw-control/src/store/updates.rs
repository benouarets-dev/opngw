//! Persistence of in-dashboard updates (ADR-0079): the release channel and the audit records of
//! update requests. The jobs themselves live in files shared with the updater container.

use async_trait::async_trait;

use super::sqlite::append_audit;
use super::{SqliteStore, StoreResult};
use crate::audit::AuditEntry;

/// Persistence of in-dashboard updates.
#[async_trait]
pub trait UpdateStore: Send + Sync + std::fmt::Debug {
    /// The stored release channel (`final` or `beta`); `None` if none was chosen yet.
    async fn update_channel(&self) -> StoreResult<Option<String>>;
    /// Stores the release channel.
    async fn set_update_channel(&self, channel: &str, audit: AuditEntry) -> StoreResult<()>;
    /// Records an update request (the request file is written by the caller).
    async fn record_update_request(&self, audit: AuditEntry) -> StoreResult<()>;
}

#[async_trait]
impl UpdateStore for SqliteStore {
    async fn update_channel(&self) -> StoreResult<Option<String>> {
        Ok(
            sqlx::query_scalar("SELECT channel FROM platform_updates WHERE id = 1")
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    async fn set_update_channel(&self, channel: &str, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "INSERT INTO platform_updates (id, channel) VALUES (1, ?) \
             ON CONFLICT (id) DO UPDATE SET channel = excluded.channel",
        )
        .bind(channel)
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn record_update_request(&self, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_channel_is_stored_once() {
        let store = SqliteStore::open("sqlite::memory:").await.unwrap();
        assert_eq!(store.update_channel().await.unwrap(), None);
        for channel in ["beta", "final", "beta"] {
            store
                .set_update_channel(
                    channel,
                    AuditEntry::new(None, "platform.update.channel", "updates"),
                )
                .await
                .unwrap();
        }
        assert_eq!(
            store.update_channel().await.unwrap().as_deref(),
            Some("beta")
        );
        assert!(
            store
                .set_update_channel(
                    "nightly",
                    AuditEntry::new(None, "platform.update.channel", "updates")
                )
                .await
                .is_err()
        );
    }
}
