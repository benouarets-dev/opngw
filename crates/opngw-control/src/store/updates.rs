//! Persistence of in-dashboard updates (ADR-0079): the release channel, the switch for automatic
//! updates and the audit records of update requests and outcomes. The jobs themselves live in
//! files shared with the updater container.

use async_trait::async_trait;

use super::sqlite::append_audit;
use super::{SqliteStore, StoreResult};
use crate::audit::AuditEntry;

/// Persistence of in-dashboard updates.
#[async_trait]
pub trait UpdateStore: Send + Sync + std::fmt::Debug {
    /// The stored release channel (`final`, `beta` or `dev`); `None` if none was chosen yet.
    async fn update_channel(&self) -> StoreResult<Option<String>>;
    /// Stores the release channel.
    async fn set_update_channel(&self, channel: &str, audit: AuditEntry) -> StoreResult<()>;
    /// Records an update request (the request file is written by the caller).
    async fn record_update_request(&self, audit: AuditEntry) -> StoreResult<()>;
    /// Whether automatic updates are on; `None` if nobody chose yet (the configured default).
    async fn update_auto(&self) -> StoreResult<Option<bool>>;
    /// Turns automatic updates on or off.
    async fn set_update_auto(&self, enabled: bool, audit: AuditEntry) -> StoreResult<()>;
    /// Records the outcome of an update job in the audit log, once per job: `false` if it was
    /// recorded before.
    async fn record_update_result(&self, job_id: &str, audit: AuditEntry) -> StoreResult<bool>;
}

#[async_trait]
impl UpdateStore for SqliteStore {
    async fn update_channel(&self) -> StoreResult<Option<String>> {
        Ok(sqlx::query_scalar::<_, Option<String>>(
            "SELECT channel FROM platform_updates WHERE id = 1",
        )
        .fetch_optional(&self.pool)
        .await?
        .flatten())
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

    async fn update_auto(&self) -> StoreResult<Option<bool>> {
        Ok(sqlx::query_scalar::<_, Option<bool>>(
            "SELECT auto_update FROM platform_updates WHERE id = 1",
        )
        .fetch_optional(&self.pool)
        .await?
        .flatten())
    }

    async fn set_update_auto(&self, enabled: bool, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "INSERT INTO platform_updates (id, auto_update) VALUES (1, ?) \
             ON CONFLICT (id) DO UPDATE SET auto_update = excluded.auto_update",
        )
        .bind(enabled)
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn record_update_result(&self, job_id: &str, audit: AuditEntry) -> StoreResult<bool> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let inserted = sqlx::query(
            "INSERT INTO platform_update_results (job_id, recorded_at) VALUES (?, ?) \
             ON CONFLICT (job_id) DO NOTHING",
        )
        .bind(job_id)
        .bind(crate::clock::format(crate::clock::now()))
        .execute(&mut *tx)
        .await?
        .rows_affected()
            > 0;
        if inserted {
            append_audit(&mut tx, audit).await?;
        }
        tx.commit().await?;
        Ok(inserted)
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

    #[tokio::test]
    async fn auto_updates_and_results_are_stored() {
        let store = SqliteStore::open("sqlite::memory:").await.unwrap();
        assert_eq!(store.update_auto().await.unwrap(), None);
        let audit = || AuditEntry::new(None, "platform.update.auto", "updates");
        store.set_update_auto(true, audit()).await.unwrap();
        assert_eq!(store.update_auto().await.unwrap(), Some(true));
        // The channel is still unset, and setting it keeps the switch.
        assert_eq!(store.update_channel().await.unwrap(), None);
        store
            .set_update_channel(
                "dev",
                AuditEntry::new(None, "platform.update.channel", "updates"),
            )
            .await
            .unwrap();
        assert_eq!(
            store.update_channel().await.unwrap().as_deref(),
            Some("dev")
        );
        assert_eq!(store.update_auto().await.unwrap(), Some(true));
        store.set_update_auto(false, audit()).await.unwrap();
        assert_eq!(store.update_auto().await.unwrap(), Some(false));
        let result = || AuditEntry::new(None, "platform.update.result", "update:1");
        assert!(store.record_update_result("1", result()).await.unwrap());
        assert!(!store.record_update_result("1", result()).await.unwrap());
        assert!(store.record_update_result("2", result()).await.unwrap());
    }

    /// Two migrations with one number break every installation that has one of them applied
    /// (sqlx keys them by number): numbers are unique.
    #[test]
    fn migration_numbers_are_unique() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/migrations/sqlite");
        let mut seen = std::collections::HashMap::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            let Some((number, _)) = name.split_once('_') else {
                continue;
            };
            if let Some(other) = seen.insert(number.to_owned(), name.clone()) {
                panic!("migrations {other} and {name} share the number {number}");
            }
        }
        assert!(seen.len() > 100);
    }
}
