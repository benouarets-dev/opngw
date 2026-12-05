//! Persistence of the PKI ([`PkiStore`]) – SQLite implementation.

use async_trait::async_trait;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, map_conflict, opt_ts, opt_uuid, ts};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// A stored certificate authority.
#[derive(Debug, Clone)]
pub struct StoredCa {
    /// `root`, `infra` or `tenant`.
    pub id: String,
    /// Parent CA.
    pub parent_id: Option<String>,
    /// Certificate (DER).
    pub cert_der: Vec<u8>,
    /// Private key sealed with the vault; `None` if taken offline.
    pub sealed_key: Option<Vec<u8>>,
    /// Last CRL number.
    pub crl_number: i64,
    /// CRL (DER) served while the key is offline.
    pub offline_crl: Option<Vec<u8>>,
}

/// An issued leaf certificate.
#[derive(Debug, Clone)]
pub struct StoredCert {
    /// Serial (hex).
    pub serial: String,
    /// Issuing CA.
    pub ca_id: String,
    /// Tenant (tenant certificates).
    pub tenant_id: Option<Uuid>,
    /// `server`, `client`, `node`.
    pub profile: String,
    /// Common name.
    pub common_name: String,
    /// Subject alternative names.
    pub names: Vec<String>,
    /// Certificate (DER).
    pub cert_der: Vec<u8>,
    /// Expiry.
    pub not_after: OffsetDateTime,
    /// Issue time.
    pub created_at: OffsetDateTime,
    /// Issuing user.
    pub created_by: Option<Uuid>,
    /// Revocation time.
    pub revoked_at: Option<OffsetDateTime>,
}

/// Certificate authorities and issued certificates.
#[async_trait]
pub trait PkiStore: Send + Sync + std::fmt::Debug {
    /// All CAs, root first.
    async fn authorities(&self) -> StoreResult<Vec<StoredCa>>;
    /// Stores the whole CA hierarchy once (rejected if one exists).
    async fn create_authorities(&self, cas: &[StoredCa], audit: AuditEntry) -> StoreResult<()>;
    /// Adds one intermediate to an existing hierarchy (rejected if the id exists).
    async fn add_authority(&self, ca: &StoredCa, audit: AuditEntry) -> StoreResult<()>;
    /// Removes the sealed key of a CA (taken offline) and stores the CRL served meanwhile.
    async fn take_ca_offline(&self, id: &str, crl_der: &[u8], audit: AuditEntry)
    -> StoreResult<()>;
    /// Stores the sealed key of an offline CA again.
    async fn bring_ca_online(
        &self,
        id: &str,
        sealed_key: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Increments and returns the CRL number of a CA.
    async fn next_crl_number(&self, id: &str) -> StoreResult<i64>;

    /// Records an issued certificate.
    async fn add_certificate(
        &self,
        cert: &StoredCert,
        audit: Option<AuditEntry>,
    ) -> StoreResult<()>;
    /// Certificates of a tenant, newest first.
    async fn tenant_certificates(&self, tenant: Uuid) -> StoreResult<Vec<StoredCert>>;
    /// One certificate.
    async fn certificate(&self, serial: &str) -> StoreResult<Option<StoredCert>>;
    /// Revokes a certificate of a tenant.
    async fn revoke_certificate(
        &self,
        tenant: Uuid,
        serial: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Revokes a certificate without tenant issued by `ca_id` (platform ACME directory).
    async fn revoke_platform_certificate(
        &self,
        ca_id: &str,
        serial: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Revoked, not yet expired certificates of a CA (CRL content).
    async fn revoked(&self, ca_id: &str) -> StoreResult<Vec<(String, OffsetDateTime)>>;
}

#[derive(FromRow)]
struct CertRow {
    serial: String,
    ca_id: String,
    tenant_id: Option<String>,
    profile: String,
    common_name: String,
    names: String,
    cert_der: Vec<u8>,
    not_after: String,
    created_at: String,
    created_by: Option<String>,
    revoked_at: Option<String>,
}

impl CertRow {
    fn into_cert(self) -> StoreResult<StoredCert> {
        Ok(StoredCert {
            tenant_id: opt_uuid(self.tenant_id.as_deref())?,
            names: serde_json::from_str(&self.names)
                .map_err(|e| StoreError::Corrupt(e.to_string()))?,
            not_after: ts(&self.not_after)?,
            created_at: ts(&self.created_at)?,
            created_by: opt_uuid(self.created_by.as_deref())?,
            revoked_at: opt_ts(self.revoked_at.as_deref())?,
            serial: self.serial,
            ca_id: self.ca_id,
            profile: self.profile,
            common_name: self.common_name,
            cert_der: self.cert_der,
        })
    }
}

macro_rules! cert_select {
    ($where:literal) => {
        concat!(
            "SELECT serial, ca_id, tenant_id, profile, common_name, names, cert_der, not_after, created_at, ",
            "created_by, revoked_at FROM certificates ",
            $where
        )
    };
}

#[async_trait]
impl PkiStore for SqliteStore {
    async fn authorities(&self) -> StoreResult<Vec<StoredCa>> {
        type Row = (
            String,
            Option<String>,
            Vec<u8>,
            Option<Vec<u8>>,
            i64,
            Option<Vec<u8>>,
        );
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT id, parent_id, cert_der, sealed_key, crl_number, offline_crl FROM certificate_authorities \
             ORDER BY CASE id WHEN 'root' THEN 0 ELSE 1 END, id",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(id, parent_id, cert_der, sealed_key, crl_number, offline_crl)| StoredCa {
                    id,
                    parent_id,
                    cert_der,
                    sealed_key,
                    crl_number,
                    offline_crl,
                },
            )
            .collect())
    }

    async fn create_authorities(&self, cas: &[StoredCa], audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let existing: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM certificate_authorities")
            .fetch_one(&mut *tx)
            .await?;
        if existing > 0 {
            return Err(StoreError::Rejected(
                "the certificate authorities already exist",
            ));
        }
        let now = clock::format(clock::now());
        for ca in cas {
            sqlx::query(
                "INSERT INTO certificate_authorities (id, parent_id, cert_der, sealed_key, created_at) VALUES (?, ?, ?, ?, ?)",
            )
            .bind(&ca.id)
            .bind(&ca.parent_id)
            .bind(&ca.cert_der)
            .bind(&ca.sealed_key)
            .bind(&now)
            .execute(&mut *tx)
            .await
            .map_err(map_conflict)?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn add_authority(&self, ca: &StoredCa, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "INSERT INTO certificate_authorities (id, parent_id, cert_der, sealed_key, created_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&ca.id)
        .bind(&ca.parent_id)
        .bind(&ca.cert_der)
        .bind(&ca.sealed_key)
        .bind(clock::format(clock::now()))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn take_ca_offline(
        &self,
        id: &str,
        crl_der: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let n = sqlx::query(
            "UPDATE certificate_authorities SET sealed_key = NULL, offline_crl = ? WHERE id = ? AND sealed_key IS NOT NULL",
        )
        .bind(crl_der)
        .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn bring_ca_online(
        &self,
        id: &str,
        sealed_key: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let n = sqlx::query(
            "UPDATE certificate_authorities SET sealed_key = ?, offline_crl = NULL WHERE id = ? AND sealed_key IS NULL",
        )
        .bind(sealed_key)
        .bind(id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn next_crl_number(&self, id: &str) -> StoreResult<i64> {
        Ok(sqlx::query_scalar("UPDATE certificate_authorities SET crl_number = crl_number + 1 WHERE id = ? RETURNING crl_number")
            .bind(id)
            .fetch_one(&self.pool)
            .await?)
    }

    async fn add_certificate(&self, c: &StoredCert, audit: Option<AuditEntry>) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "INSERT INTO certificates (serial, ca_id, tenant_id, profile, common_name, names, cert_der, not_after, \
             created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&c.serial)
        .bind(&c.ca_id)
        .bind(c.tenant_id.map(|t| t.to_string()))
        .bind(&c.profile)
        .bind(&c.common_name)
        .bind(serde_json::to_string(&c.names).map_err(|e| StoreError::Corrupt(e.to_string()))?)
        .bind(&c.cert_der)
        .bind(clock::format(c.not_after))
        .bind(clock::format(c.created_at))
        .bind(c.created_by.map(|u| u.to_string()))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        if let Some(audit) = audit {
            append_audit(&mut tx, audit).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn tenant_certificates(&self, tenant: Uuid) -> StoreResult<Vec<StoredCert>> {
        let rows: Vec<CertRow> =
            sqlx::query_as(cert_select!("WHERE tenant_id = ? ORDER BY created_at DESC"))
                .bind(tenant.to_string())
                .fetch_all(&self.pool)
                .await?;
        rows.into_iter().map(CertRow::into_cert).collect()
    }

    async fn certificate(&self, serial: &str) -> StoreResult<Option<StoredCert>> {
        let row: Option<CertRow> = sqlx::query_as(cert_select!("WHERE serial = ?"))
            .bind(serial)
            .fetch_optional(&self.pool)
            .await?;
        row.map(CertRow::into_cert).transpose()
    }

    async fn revoke_certificate(
        &self,
        tenant: Uuid,
        serial: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let n = sqlx::query("UPDATE certificates SET revoked_at = ? WHERE serial = ? AND tenant_id = ? AND revoked_at IS NULL")
            .bind(clock::format(clock::now()))
            .bind(serial)
            .bind(tenant.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn revoke_platform_certificate(
        &self,
        ca_id: &str,
        serial: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let n = sqlx::query(
            "UPDATE certificates SET revoked_at = ? WHERE serial = ? AND ca_id = ? \
             AND tenant_id IS NULL AND revoked_at IS NULL",
        )
        .bind(clock::format(clock::now()))
        .bind(serial)
        .bind(ca_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn revoked(&self, ca_id: &str) -> StoreResult<Vec<(String, OffsetDateTime)>> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT serial, revoked_at FROM certificates WHERE ca_id = ? AND revoked_at IS NOT NULL AND not_after > ? \
             ORDER BY serial",
        )
        .bind(ca_id)
        .bind(clock::format(clock::now()))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(serial, at)| Ok((serial, ts(&at)?)))
            .collect()
    }
}
