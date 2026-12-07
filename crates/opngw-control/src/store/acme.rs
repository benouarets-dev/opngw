//! Persistence of the ACME client ([`AcmeStore`]) – SQLite implementation.

use async_trait::async_trait;
use opngw_core::snapshot::{AcmeChallenge, AcmeTlsAlpnChallenge};
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, map_conflict, opt_ts, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// How the CA validates control over the names of a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Challenge {
    /// HTTP-01 via the gateways' HTTP listener (port 80).
    #[default]
    Http01,
    /// TLS-ALPN-01 via the gateways' TLS listener (port 443).
    TlsAlpn01,
    /// DNS-01 via a DNS provider of the tenant; the only way to wildcard names.
    Dns01,
}

impl Challenge {
    /// Name as in RFC 8555/8737 and the API.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http01 => "http-01",
            Self::TlsAlpn01 => "tls-alpn-01",
            Self::Dns01 => "dns-01",
        }
    }

    /// Parses the name.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "http-01" => Some(Self::Http01),
            "tls-alpn-01" => Some(Self::TlsAlpn01),
            "dns-01" => Some(Self::Dns01),
            _ => None,
        }
    }
}

/// A challenge the gateways must answer while an order runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayChallenge {
    /// Answered on `/.well-known/acme-challenge/<token>`.
    Http01(AcmeChallenge),
    /// Answered in the TLS handshake for the host.
    TlsAlpn01(AcmeTlsAlpnChallenge),
}

/// A DNS provider of a tenant (DNS-01).
#[derive(Debug, Clone)]
pub struct DnsProviderRecord {
    /// Id.
    pub id: Uuid,
    /// Tenant.
    pub tenant_id: Uuid,
    /// Display name, unique per tenant.
    pub name: String,
    /// `cloudflare` or `webhook`.
    pub kind: String,
    /// Non-secret settings (JSON object).
    pub settings: serde_json::Value,
    /// Credentials, sealed with the vault (`dns-provider:<id>`).
    pub sealed_secret: Vec<u8>,
    /// Creation time.
    pub created_at: OffsetDateTime,
}

/// Durable identity of a DNS record created through the deployment API.
#[derive(Debug, Clone)]
pub struct ManagedDnsRecord {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub dns_provider_id: Uuid,
    pub name: String,
    pub kind: String,
    pub content: String,
    pub state: String,
    pub remote_zone_id: Option<String>,
    pub remote_record_id: Option<String>,
    pub pending_action: Option<String>,
    pub pending_content: Option<String>,
    pub created_at: OffsetDateTime,
    /// Why opngw owns the record (ADR-0115): `None` for route records and deployment
    /// declarations, `record` for the records API, `verification:<claim>` for a domain
    /// verification record opngw published itself.
    pub purpose: Option<String>,
}

/// A public listener certificate.
#[derive(Debug, Clone)]
pub struct PublicCert {
    /// Id.
    pub id: Uuid,
    /// Tenant; `None` for platform certificates (the consoles behind the gateway).
    pub tenant_id: Option<Uuid>,
    /// DNS names.
    pub hosts: Vec<String>,
    /// `pending`, `valid` or `failed`.
    pub status: String,
    /// Chain (PEM) once issued.
    pub chain_pem: Option<String>,
    /// Sealed private key once issued.
    pub sealed_key: Option<Vec<u8>>,
    /// Validity.
    pub not_before: Option<OffsetDateTime>,
    /// Expiry.
    pub not_after: Option<OffsetDateTime>,
    /// Last failure.
    pub last_error: Option<String>,
    /// Last order attempt.
    pub attempted_at: Option<OffsetDateTime>,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Validation method.
    pub challenge: Challenge,
    /// DNS provider (DNS-01 only).
    pub dns_provider_id: Option<Uuid>,
}

/// ACME account, public certificates and pending challenges.
#[async_trait]
pub trait AcmeStore: Send + Sync + std::fmt::Debug {
    /// Sealed account credentials for a directory.
    async fn acme_account(&self, directory: &str) -> StoreResult<Option<Vec<u8>>>;
    /// Stores sealed account credentials.
    async fn set_acme_account(&self, directory: &str, sealed: &[u8]) -> StoreResult<()>;

    /// All public certificates (issuer loop).
    async fn public_certs(&self) -> StoreResult<Vec<PublicCert>>;
    /// Public certificates of a tenant.
    async fn tenant_public_certs(&self, tenant: Uuid) -> StoreResult<Vec<PublicCert>>;
    /// Requests a certificate; rejected if one of the hosts already has one.
    async fn create_public_cert(&self, cert: &PublicCert, audit: AuditEntry) -> StoreResult<()>;
    /// Deletes a certificate of a tenant.
    async fn delete_public_cert(
        &self,
        tenant: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Marks the start of an order attempt.
    async fn mark_attempt(&self, id: Uuid) -> StoreResult<()>;
    /// Stores an issued certificate.
    async fn store_issued(
        &self,
        id: Uuid,
        chain_pem: &str,
        sealed_key: &[u8],
        not_before: OffsetDateTime,
        not_after: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Records a failed order (a valid certificate stays in use).
    async fn store_failure(&self, id: Uuid, error: &str) -> StoreResult<()>;

    /// Replaces the challenges of a certificate (empty = remove).
    async fn set_challenges(&self, id: Uuid, challenges: &[GatewayChallenge]) -> StoreResult<()>;

    /// DNS providers of a tenant.
    async fn dns_providers(&self, tenant: Uuid) -> StoreResult<Vec<DnsProviderRecord>>;
    /// One DNS provider.
    async fn dns_provider(&self, id: Uuid) -> StoreResult<Option<DnsProviderRecord>>;
    /// Adds a DNS provider; the name must be unique in the tenant.
    async fn create_dns_provider(
        &self,
        p: &DnsProviderRecord,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deletes a DNS provider; rejected while a certificate uses it.
    async fn delete_dns_provider(
        &self,
        tenant: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;

    /// Creates a durable pending intent, or returns an identical existing intent for retry.
    async fn reserve_managed_dns_record(
        &self,
        record: &ManagedDnsRecord,
        audit: AuditEntry,
    ) -> StoreResult<ManagedDnsRecord>;
    /// Marks a pending record active after the provider returns its stable record ID.
    async fn activate_managed_dns_record(
        &self,
        id: Uuid,
        zone_id: &str,
        record_id: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Lists the tenant's opngw-owned DNS records, including recoverable pending intents.
    async fn managed_dns_records(&self, tenant: Uuid) -> StoreResult<Vec<ManagedDnsRecord>>;
    /// Active domain verification records opngw published (ADR-0115), of every tenant, newest
    /// first, created after `since`.
    async fn verification_dns_records(
        &self,
        since: OffsetDateTime,
    ) -> StoreResult<Vec<ManagedDnsRecord>>;
    async fn begin_managed_dns_mutation(
        &self,
        tenant: Uuid,
        id: Uuid,
        action: &str,
        desired: Option<&str>,
        audit: AuditEntry,
    ) -> StoreResult<ManagedDnsRecord>;
    async fn finish_managed_dns_update(
        &self,
        tenant: Uuid,
        id: Uuid,
        desired: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    async fn finish_managed_dns_delete(
        &self,
        tenant: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;
}

#[derive(FromRow)]
struct Row {
    id: String,
    tenant_id: Option<String>,
    hosts: String,
    status: String,
    chain_pem: Option<String>,
    sealed_key: Option<Vec<u8>>,
    not_before: Option<String>,
    not_after: Option<String>,
    last_error: Option<String>,
    attempted_at: Option<String>,
    created_at: String,
    challenge: String,
    dns_provider_id: Option<String>,
}

impl Row {
    fn into_cert(self) -> StoreResult<PublicCert> {
        Ok(PublicCert {
            id: uuid(&self.id)?,
            tenant_id: self.tenant_id.as_deref().map(uuid).transpose()?,
            hosts: serde_json::from_str(&self.hosts)
                .map_err(|e| StoreError::Corrupt(e.to_string()))?,
            status: self.status,
            chain_pem: self.chain_pem,
            sealed_key: self.sealed_key,
            not_before: opt_ts(self.not_before.as_deref())?,
            not_after: opt_ts(self.not_after.as_deref())?,
            last_error: self.last_error,
            attempted_at: opt_ts(self.attempted_at.as_deref())?,
            created_at: ts(&self.created_at)?,
            challenge: Challenge::parse(&self.challenge)
                .ok_or_else(|| StoreError::Corrupt(format!("challenge {}", self.challenge)))?,
            dns_provider_id: self.dns_provider_id.as_deref().map(uuid).transpose()?,
        })
    }
}

macro_rules! select {
    ($where:literal) => {
        concat!(
            "SELECT id, tenant_id, hosts, status, chain_pem, sealed_key, not_before, not_after, last_error, ",
            "attempted_at, created_at, challenge, dns_provider_id FROM public_certificates ",
            $where
        )
    };
}

#[async_trait]
impl AcmeStore for SqliteStore {
    async fn acme_account(&self, directory: &str) -> StoreResult<Option<Vec<u8>>> {
        Ok(
            sqlx::query_scalar("SELECT sealed_credentials FROM acme_account WHERE directory = ?")
                .bind(directory)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    async fn set_acme_account(&self, directory: &str, sealed: &[u8]) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO acme_account (directory, sealed_credentials, created_at) VALUES (?, ?, ?) \
             ON CONFLICT (directory) DO UPDATE SET sealed_credentials = excluded.sealed_credentials",
        )
        .bind(directory)
        .bind(sealed)
        .bind(clock::format(clock::now()))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn public_certs(&self) -> StoreResult<Vec<PublicCert>> {
        let rows: Vec<Row> = sqlx::query_as(select!("ORDER BY created_at"))
            .fetch_all(&self.pool)
            .await?;
        rows.into_iter().map(Row::into_cert).collect()
    }

    async fn tenant_public_certs(&self, tenant: Uuid) -> StoreResult<Vec<PublicCert>> {
        let rows: Vec<Row> = sqlx::query_as(select!("WHERE tenant_id = ? ORDER BY created_at"))
            .bind(tenant.to_string())
            .fetch_all(&self.pool)
            .await?;
        rows.into_iter().map(Row::into_cert).collect()
    }

    async fn create_public_cert(&self, cert: &PublicCert, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let existing: Vec<String> = sqlx::query_scalar("SELECT hosts FROM public_certificates")
            .fetch_all(&mut *tx)
            .await?;
        for hosts in existing {
            let hosts: Vec<String> =
                serde_json::from_str(&hosts).map_err(|e| StoreError::Corrupt(e.to_string()))?;
            if hosts.iter().any(|h| cert.hosts.contains(h)) {
                return Err(StoreError::Rejected(
                    "a certificate for one of these hosts already exists",
                ));
            }
        }
        let now = clock::format(cert.created_at);
        sqlx::query(
            "INSERT INTO public_certificates (id, tenant_id, hosts, status, challenge, dns_provider_id, created_at, updated_at) \
             VALUES (?, ?, ?, 'pending', ?, ?, ?, ?)",
        )
        .bind(cert.id.to_string())
        .bind(cert.tenant_id.map(|id| id.to_string()))
        .bind(serde_json::to_string(&cert.hosts).map_err(|e| StoreError::Corrupt(e.to_string()))?)
        .bind(cert.challenge.as_str())
        .bind(cert.dns_provider_id.map(|id| id.to_string()))
        .bind(&now)
        .bind(&now)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_public_cert(
        &self,
        tenant: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query("DELETE FROM public_certificates WHERE id = ? AND tenant_id = ?")
            .bind(id.to_string())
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

    async fn mark_attempt(&self, id: Uuid) -> StoreResult<()> {
        sqlx::query("UPDATE public_certificates SET attempted_at = ? WHERE id = ?")
            .bind(clock::format(clock::now()))
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn store_issued(
        &self,
        id: Uuid,
        chain_pem: &str,
        sealed_key: &[u8],
        not_before: OffsetDateTime,
        not_after: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "UPDATE public_certificates SET status = 'valid', chain_pem = ?, sealed_key = ?, not_before = ?, \
             not_after = ?, last_error = NULL, updated_at = ? WHERE id = ?",
        )
        .bind(chain_pem)
        .bind(sealed_key)
        .bind(clock::format(not_before))
        .bind(clock::format(not_after))
        .bind(clock::format(clock::now()))
        .bind(id.to_string())
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn store_failure(&self, id: Uuid, error: &str) -> StoreResult<()> {
        sqlx::query(
            "UPDATE public_certificates SET status = CASE WHEN chain_pem IS NULL THEN 'failed' ELSE status END, \
             last_error = ?, updated_at = ? WHERE id = ?",
        )
        .bind(error)
        .bind(clock::format(clock::now()))
        .bind(id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn set_challenges(&self, id: Uuid, challenges: &[GatewayChallenge]) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query("DELETE FROM acme_challenges WHERE certificate_id = ?")
            .bind(id.to_string())
            .execute(&mut *tx)
            .await?;
        for c in challenges {
            // TLS-ALPN-01 rows are keyed by a token too (the ACME token, unique per challenge).
            let (kind, token, host, key_authorization) = match c {
                GatewayChallenge::Http01(c) => {
                    ("http-01", c.token.as_str(), None, &c.key_authorization)
                }
                GatewayChallenge::TlsAlpn01(c) => (
                    "tls-alpn-01",
                    c.key_authorization.split('.').next().unwrap_or_default(),
                    Some(c.host.as_str()),
                    &c.key_authorization,
                ),
            };
            sqlx::query(
                "INSERT INTO acme_challenges (token, key_authorization, certificate_id, created_at, kind, host) \
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(token)
            .bind(key_authorization)
            .bind(id.to_string())
            .bind(clock::format(clock::now()))
            .bind(kind)
            .bind(host)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn dns_providers(&self, tenant: Uuid) -> StoreResult<Vec<DnsProviderRecord>> {
        let rows: Vec<DnsRow> = sqlx::query_as(
            "SELECT id, tenant_id, name, kind, settings, sealed_secret, created_at FROM dns_providers \
             WHERE tenant_id = ? ORDER BY name",
        )
        .bind(tenant.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(DnsRow::into_record).collect()
    }

    async fn dns_provider(&self, id: Uuid) -> StoreResult<Option<DnsProviderRecord>> {
        let row: Option<DnsRow> = sqlx::query_as(
            "SELECT id, tenant_id, name, kind, settings, sealed_secret, created_at FROM dns_providers WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(DnsRow::into_record).transpose()
    }

    async fn create_dns_provider(
        &self,
        p: &DnsProviderRecord,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO dns_providers (id, tenant_id, name, kind, settings, sealed_secret, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(p.id.to_string())
        .bind(p.tenant_id.to_string())
        .bind(&p.name)
        .bind(&p.kind)
        .bind(p.settings.to_string())
        .bind(&p.sealed_secret)
        .bind(clock::format(p.created_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_dns_provider(
        &self,
        tenant: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        // Checked explicitly for a clear error; the foreign key (RESTRICT) backs it up.
        let used: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM public_certificates WHERE dns_provider_id = ?",
        )
        .bind(id.to_string())
        .fetch_one(&mut *tx)
        .await?;
        if used > 0 {
            return Err(StoreError::Rejected(
                "the DNS provider is used by a certificate",
            ));
        }
        let managed: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM managed_dns_records WHERE dns_provider_id = ?",
        )
        .bind(id.to_string())
        .fetch_one(&mut *tx)
        .await?;
        if managed > 0 {
            return Err(StoreError::Rejected(
                "the DNS provider has opngw-managed records",
            ));
        }
        let declared: i64 = sqlx::query_scalar(
            "SELECT (SELECT COUNT(*) FROM tenant_dns_declarations WHERE dns_provider_id = ?) + \
             (SELECT COUNT(*) FROM deployment_dns_declarations WHERE dns_provider_id = ?)",
        )
        .bind(id.to_string())
        .bind(id.to_string())
        .fetch_one(&mut *tx)
        .await?;
        if declared > 0 {
            return Err(StoreError::Rejected(
                "the DNS provider is referenced by a DNS declaration",
            ));
        }
        let bound: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM application_dns_bindings WHERE dns_provider_id = ?",
        )
        .bind(id.to_string())
        .fetch_one(&mut *tx)
        .await?;
        if bound > 0 {
            return Err(StoreError::Rejected(
                "the DNS provider publishes an application environment (DNS binding)",
            ));
        }
        let n = sqlx::query("DELETE FROM dns_providers WHERE id = ? AND tenant_id = ?")
            .bind(id.to_string())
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

    async fn reserve_managed_dns_record(
        &self,
        record: &ManagedDnsRecord,
        audit: AuditEntry,
    ) -> StoreResult<ManagedDnsRecord> {
        let mut tx = self.pool.begin_write().await?;
        let existing: Option<ManagedDnsRow> = sqlx::query_as(
            "SELECT id, tenant_id, dns_provider_id, name, kind, content, state, \
             remote_zone_id, remote_record_id, pending_action, pending_content, created_at, purpose FROM managed_dns_records \
             WHERE dns_provider_id = ? AND name = ? AND kind = ? AND (? = 0 OR content = ?)",
        )
        .bind(record.dns_provider_id.to_string())
        .bind(&record.name)
        .bind(&record.kind)
        // Record-set types (ADR-0115) hold several values; A/AAAA/CNAME one per name and type.
        .bind(i64::from(crate::dns::rdata::is_set_kind(&record.kind)))
        .bind(&record.content)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(existing) = existing {
            let existing = existing.into_record()?;
            if existing.tenant_id != record.tenant_id || existing.content != record.content {
                return Err(StoreError::Conflict);
            }
            return Ok(existing);
        }
        sqlx::query(
            "INSERT INTO managed_dns_records (id, tenant_id, dns_provider_id, name, kind, \
             content, state, created_at, updated_at, purpose) \
             VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)",
        )
        .bind(record.id.to_string())
        .bind(record.tenant_id.to_string())
        .bind(record.dns_provider_id.to_string())
        .bind(&record.name)
        .bind(&record.kind)
        .bind(&record.content)
        .bind(clock::format(record.created_at))
        .bind(clock::format(record.created_at))
        .bind(record.purpose.as_deref())
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(record.clone())
    }

    async fn activate_managed_dns_record(
        &self,
        id: Uuid,
        zone_id: &str,
        record_id: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query(
            "UPDATE managed_dns_records SET state = 'active', remote_zone_id = ?, \
             remote_record_id = ?, updated_at = ? WHERE id = ? AND state = 'pending'",
        )
        .bind(zone_id)
        .bind(record_id)
        .bind(clock::format(clock::now()))
        .bind(id.to_string())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(StoreError::Conflict);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn managed_dns_records(&self, tenant: Uuid) -> StoreResult<Vec<ManagedDnsRecord>> {
        let rows: Vec<ManagedDnsRow> = sqlx::query_as(
            "SELECT id, tenant_id, dns_provider_id, name, kind, content, state, \
             remote_zone_id, remote_record_id, pending_action, pending_content, created_at, purpose FROM managed_dns_records \
             WHERE tenant_id = ? ORDER BY name, kind",
        )
        .bind(tenant.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(ManagedDnsRow::into_record).collect()
    }

    async fn verification_dns_records(
        &self,
        since: OffsetDateTime,
    ) -> StoreResult<Vec<ManagedDnsRecord>> {
        let rows: Vec<ManagedDnsRow> = sqlx::query_as(
            "SELECT id, tenant_id, dns_provider_id, name, kind, content, state, \
             remote_zone_id, remote_record_id, pending_action, pending_content, created_at, purpose \
             FROM managed_dns_records WHERE purpose LIKE 'verification:%' AND state = 'active' \
             AND created_at >= ? ORDER BY created_at DESC LIMIT 500",
        )
        .bind(clock::format(since))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(ManagedDnsRow::into_record).collect()
    }

    async fn begin_managed_dns_mutation(
        &self,
        tenant: Uuid,
        id: Uuid,
        action: &str,
        desired: Option<&str>,
        audit: AuditEntry,
    ) -> StoreResult<ManagedDnsRecord> {
        if !matches!((action, desired), ("update", Some(_)) | ("delete", None)) {
            return Err(StoreError::Conflict);
        }
        let mut tx = self.pool.begin_write().await?;
        let row: ManagedDnsRow = sqlx::query_as(
            "SELECT id, tenant_id, dns_provider_id, name, kind, content, state, \
             remote_zone_id, remote_record_id, pending_action, pending_content, created_at, purpose \
             FROM managed_dns_records WHERE tenant_id = ? AND id = ?",
        )
        .bind(tenant.to_string())
        .bind(id.to_string())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(StoreError::NotFound)?;
        let record = row.into_record()?;
        if record.state != "active" {
            return Err(StoreError::Conflict);
        }
        if let Some(pending) = record.pending_action.as_deref() {
            if pending != action || record.pending_content.as_deref() != desired {
                return Err(StoreError::Conflict);
            }
            return Ok(record);
        }
        sqlx::query(
            "UPDATE managed_dns_records SET pending_action = ?, pending_content = ?, \
            updated_at = ? WHERE tenant_id = ? AND id = ? AND pending_action IS NULL",
        )
        .bind(action)
        .bind(desired)
        .bind(clock::format(clock::now()))
        .bind(tenant.to_string())
        .bind(id.to_string())
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(ManagedDnsRecord {
            pending_action: Some(action.into()),
            pending_content: desired.map(str::to_owned),
            ..record
        })
    }

    async fn finish_managed_dns_update(
        &self,
        tenant: Uuid,
        id: Uuid,
        desired: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let changed = sqlx::query(
            "UPDATE managed_dns_records SET content = ?, pending_action = NULL, \
            pending_content = NULL, updated_at = ? WHERE tenant_id = ? AND id = ? \
            AND state = 'active' AND pending_action = 'update' AND pending_content = ?",
        )
        .bind(desired)
        .bind(clock::format(clock::now()))
        .bind(tenant.to_string())
        .bind(id.to_string())
        .bind(desired)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if changed != 1 {
            return Err(StoreError::Conflict);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn finish_managed_dns_delete(
        &self,
        tenant: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let changed = sqlx::query(
            "DELETE FROM managed_dns_records WHERE tenant_id = ? AND id = ? \
            AND state = 'active' AND pending_action = 'delete'",
        )
        .bind(tenant.to_string())
        .bind(id.to_string())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if changed != 1 {
            return Err(StoreError::Conflict);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }
}

#[derive(FromRow)]
struct ManagedDnsRow {
    id: String,
    tenant_id: String,
    dns_provider_id: String,
    name: String,
    kind: String,
    content: String,
    state: String,
    remote_zone_id: Option<String>,
    remote_record_id: Option<String>,
    pending_action: Option<String>,
    pending_content: Option<String>,
    created_at: String,
    purpose: Option<String>,
}

impl ManagedDnsRow {
    fn into_record(self) -> StoreResult<ManagedDnsRecord> {
        Ok(ManagedDnsRecord {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            dns_provider_id: uuid(&self.dns_provider_id)?,
            name: self.name,
            kind: self.kind,
            content: self.content,
            state: self.state,
            remote_zone_id: self.remote_zone_id,
            remote_record_id: self.remote_record_id,
            pending_action: self.pending_action,
            pending_content: self.pending_content,
            created_at: ts(&self.created_at)?,
            purpose: self.purpose,
        })
    }
}

#[derive(FromRow)]
struct DnsRow {
    id: String,
    tenant_id: String,
    name: String,
    kind: String,
    settings: String,
    sealed_secret: Vec<u8>,
    created_at: String,
}

impl DnsRow {
    fn into_record(self) -> StoreResult<DnsProviderRecord> {
        Ok(DnsProviderRecord {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            name: self.name,
            kind: self.kind,
            settings: serde_json::from_str(&self.settings)
                .map_err(|e| StoreError::Corrupt(e.to_string()))?,
            sealed_secret: self.sealed_secret,
            created_at: ts(&self.created_at)?,
        })
    }
}
