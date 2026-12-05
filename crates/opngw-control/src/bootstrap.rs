//! Unattended start (containers, provisioning; ADR-0026): certificate authorities on first start,
//! the sync API certificate from the own PKI with renewal, and setup keys declared in the file.

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use opngw_pki::{KeyAlgorithm, KeySource, LeafRequest, Profile, Revocation};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::api::AppState;
use crate::audit::AuditEntry;
use crate::config::{ControlConfig, SyncServerConfig};
use crate::gateway::SetupKey;
use crate::store::StoredCert;

/// Validity of the issued sync API certificate.
const SYNC_CERT_DAYS: i64 = 90;
/// Renewed when less than this is left.
const SYNC_CERT_RENEW: time::Duration = time::Duration::days(30);
const RENEW_CHECK: Duration = Duration::from_secs(3600);

/// Creates the CAs (`pki.auto_setup`) and the declared setup keys.
///
/// # Errors
///
/// Returns why a declared item cannot be created.
pub async fn run(config: &ControlConfig, state: &AppState) -> Result<(), String> {
    if config.pki.as_ref().is_some_and(|p| p.auto_setup)
        && state
            .pki
            .authorities()
            .await
            .map_err(|e| e.to_string())?
            .is_empty()
    {
        crate::api::create_authorities(state, None)
            .await
            .map_err(|e| format!("PKI setup: {e:?}"))?;
        tracing::info!("certificate authorities created (pki.auto_setup)");
    }
    for declared in &config.setup_keys {
        let secret = declared.secret()?;
        let hash = crate::auth::hash_token(&secret);
        if state
            .config
            .setup_key_exists(&hash)
            .await
            .map_err(|e| e.to_string())?
        {
            continue;
        }
        let now = crate::clock::now();
        let key = SetupKey {
            id: Uuid::now_v7(),
            name: declared.name.clone(),
            role: declared.role,
            region: declared.region.clone(),
            expires_at: now + time::Duration::days(declared.valid_days),
            max_uses: declared.max_uses,
            uses: 0,
            requires_approval: declared.requires_approval,
            revoked_at: None,
            created_at: now,
        };
        let entry = AuditEntry::new(None, "setup_key.create", format!("setup_key:{}", key.id))
            .after(serde_json::json!({ "key": &key, "declared": true }));
        state
            .config
            .create_setup_key(&key, &hash, entry)
            .await
            .map_err(|e| format!("setup key {}: {e}", declared.name))?;
        tracing::info!(name = %declared.name, role = key.role.as_str(), "declared setup key created");
    }
    Ok(())
}

/// The sync API certificate issued from the infrastructure CA; swapped on renewal.
#[derive(Debug)]
pub struct SyncCert {
    /// What the certificate is for (logs and audit).
    purpose: &'static str,
    key: ArcSwap<CertifiedKey>,
    not_after: ArcSwap<OffsetDateTime>,
}

impl ResolvesServerCert for SyncCert {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.key.load_full())
    }
}

/// Issues a server certificate for `sync.names` and writes the root CA to `sync.ca_out`.
async fn issue(
    state: &AppState,
    sync: &SyncServerConfig,
    purpose: &str,
) -> Result<(CertifiedKey, OffsetDateTime), String> {
    let ca = crate::ca::load(state.pki.as_ref(), state.vault.as_deref(), "infra")
        .await
        .map_err(|e| e.to_string())?;
    let leaf = LeafRequest {
        profile: Profile::Server,
        common_name: format!("opngw {purpose}"),
        subject_alt_names: sync.names.clone(),
        validity_days: SYNC_CERT_DAYS,
        key: KeySource::Generate(KeyAlgorithm::EcdsaP256),
    };
    let issued = ca
        .issue(&leaf, &Revocation::default())
        .map_err(|e| e.to_string())?;
    let record = StoredCert {
        serial: issued.serial.clone(),
        ca_id: "infra".into(),
        tenant_id: None,
        profile: "server".into(),
        common_name: leaf.common_name.clone(),
        names: sync.names.clone(),
        cert_der: issued.cert.to_vec(),
        not_after: issued.not_after,
        created_at: crate::clock::now(),
        created_by: None,
        revoked_at: None,
    };
    let entry = AuditEntry::new(
        None,
        "certificate.issue",
        format!("certificate:{}", issued.serial),
    )
    .after(serde_json::json!({ "purpose": purpose, "names": sync.names }));
    state
        .pki
        .add_certificate(&record, Some(entry))
        .await
        .map_err(|e| e.to_string())?;
    if let Some(path) = &sync.ca_out {
        let root = issued
            .chain
            .last()
            .ok_or("issued certificate without chain")?;
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, opngw_pki::export::pem(root))
            .and_then(|()| std::fs::rename(&tmp, path))
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    let key_der = issued.key.ok_or("no key generated")?;
    let key = rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(
        PrivatePkcs8KeyDer::from(key_der),
    ))
    .map_err(|e| e.to_string())?;
    // The leaf and the intermediate; nodes trust the root.
    let mut chain: Vec<CertificateDer<'static>> = vec![issued.cert];
    chain.extend(
        issued
            .chain
            .iter()
            .take(issued.chain.len().saturating_sub(1))
            .cloned(),
    );
    tracing::info!(serial = %issued.serial, names = ?sync.names, purpose, "listener certificate issued");
    Ok((CertifiedKey::new(chain, key), issued.not_after))
}

impl SyncCert {
    /// Issues the first certificate.
    ///
    /// # Errors
    ///
    /// Returns an error if the CAs are not set up or issuing fails.
    pub async fn new(state: &AppState, sync: &SyncServerConfig) -> Result<Arc<Self>, String> {
        Self::with_purpose(state, sync, "sync API").await
    }

    /// Issues the first certificate of another control plane listener (`sync.names`, and
    /// `sync.ca_out` if set), e.g. the platform ACME directory's (ADR-0114).
    ///
    /// # Errors
    ///
    /// Returns an error if the CAs are not set up or issuing fails.
    pub async fn with_purpose(
        state: &AppState,
        sync: &SyncServerConfig,
        purpose: &'static str,
    ) -> Result<Arc<Self>, String> {
        let (key, not_after) = issue(state, sync, purpose).await?;
        Ok(Arc::new(Self {
            purpose,
            key: ArcSwap::from_pointee(key),
            not_after: ArcSwap::from_pointee(not_after),
        }))
    }

    /// Renews the certificate before it expires until `stop` changes.
    pub async fn renew(
        self: Arc<Self>,
        state: Arc<AppState>,
        sync: SyncServerConfig,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) {
        loop {
            tokio::select! {
                () = tokio::time::sleep(RENEW_CHECK) => {}
                _ = stop.changed() => return,
            }
            if **self.not_after.load() - crate::clock::now() > SYNC_CERT_RENEW {
                continue;
            }
            match issue(&state, &sync, self.purpose).await {
                Ok((key, not_after)) => {
                    self.key.store(Arc::new(key));
                    self.not_after.store(Arc::new(not_after));
                }
                Err(err) => {
                    tracing::error!(error = %err, purpose = self.purpose, "cannot renew a listener certificate");
                }
            }
        }
    }
}
