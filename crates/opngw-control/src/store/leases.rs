//! Leases between control plane instances (ADR-0151 §2).

use time::OffsetDateTime;
use uuid::Uuid;

use super::{SqlStore, StoreResult};
use crate::clock;

impl SqlStore {
    /// Takes or renews the lease `name` for `holder` until `now + ttl`. Returns the lease's
    /// generation (fencing token, +1 on every change of holder) while `holder` holds it, `None`
    /// while another holder's lease has not expired.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn acquire_lease(
        &self,
        name: &str,
        holder: Uuid,
        holder_name: &str,
        now: OffsetDateTime,
        ttl: time::Duration,
    ) -> StoreResult<Option<i64>> {
        let now_text = clock::format(now);
        Ok(sqlx::query_scalar(
            "INSERT INTO control_leases (name, holder, holder_name, generation, acquired_at, \
             expires_at) VALUES (?1, ?2, ?3, 1, ?4, ?5) \
             ON CONFLICT (name) DO UPDATE SET \
             generation = CASE WHEN control_leases.holder = excluded.holder \
                 THEN control_leases.generation ELSE control_leases.generation + 1 END, \
             acquired_at = CASE WHEN control_leases.holder = excluded.holder \
                 THEN control_leases.acquired_at ELSE excluded.acquired_at END, \
             holder = excluded.holder, holder_name = excluded.holder_name, \
             expires_at = excluded.expires_at \
             WHERE control_leases.holder = excluded.holder OR control_leases.expires_at < ?4 \
             RETURNING generation",
        )
        .bind(name)
        .bind(holder.to_string())
        .bind(holder_name)
        .bind(&now_text)
        .bind(clock::format(now + ttl))
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Gives the lease up at once (graceful shutdown), if `holder` holds it.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn release_lease(&self, name: &str, holder: Uuid) -> StoreResult<()> {
        sqlx::query("DELETE FROM control_leases WHERE name = ? AND holder = ?")
            .bind(name)
            .bind(holder.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Current holder name and generation of the lease `name`, if any.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn lease_holder(&self, name: &str) -> StoreResult<Option<(String, String, i64)>> {
        Ok(sqlx::query_as(
            "SELECT holder, holder_name, generation FROM control_leases WHERE name = ?",
        )
        .bind(name)
        .fetch_optional(&self.pool)
        .await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn one_holder_at_a_time_and_takeover_after_expiry() {
        let store = SqlStore::open_for_tests().await.unwrap();
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        let ttl = time::Duration::seconds(15);
        let t0 = clock::now();
        assert_eq!(
            store.acquire_lease("jobs", a, "a", t0, ttl).await.unwrap(),
            Some(1)
        );
        assert_eq!(
            store.acquire_lease("jobs", b, "b", t0, ttl).await.unwrap(),
            None
        );
        // Renewal keeps the generation.
        let t1 = t0 + time::Duration::seconds(5);
        assert_eq!(
            store.acquire_lease("jobs", a, "a", t1, ttl).await.unwrap(),
            Some(1)
        );
        // Expired: b takes over with a new generation, a no longer holds it.
        let t2 = t1 + time::Duration::seconds(16);
        assert_eq!(
            store.acquire_lease("jobs", b, "b", t2, ttl).await.unwrap(),
            Some(2)
        );
        assert_eq!(
            store.acquire_lease("jobs", a, "a", t2, ttl).await.unwrap(),
            None
        );
        let (holder, name, generation) = store.lease_holder("jobs").await.unwrap().unwrap();
        assert_eq!((holder, name.as_str(), generation), (b.to_string(), "b", 2));
        // Release lets a take it at once.
        store.release_lease("jobs", a).await.unwrap();
        assert!(store.lease_holder("jobs").await.unwrap().is_some());
        store.release_lease("jobs", b).await.unwrap();
        assert_eq!(
            store.acquire_lease("jobs", a, "a", t2, ttl).await.unwrap(),
            Some(1)
        );
    }
}
