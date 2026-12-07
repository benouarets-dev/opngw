//! Loading certificate authorities from the store (shared by the management and sync APIs).

use opngw_pki::Authority;
use opngw_pki::vault::Vault;
use rustls_pki_types::CertificateDer;

use crate::store::PkiStore;

/// Why a CA cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum CaError {
    /// No `[pki]` section.
    #[error("the PKI is not configured ([pki] in control.toml)")]
    NotConfigured,
    /// No setup yet, or the CA does not exist.
    #[error("the certificate authorities are not set up yet")]
    NotSetUp,
    /// The key was taken offline.
    #[error("the key of this CA is offline")]
    KeyOffline,
    /// Store, vault or parsing failure.
    #[error("{0}")]
    Internal(String),
}

/// Loads a CA with its unsealed key and its parents up to the root.
///
/// # Errors
///
/// Returns why the CA cannot be used.
pub async fn load(
    pki: &dyn PkiStore,
    vault: Option<&Vault>,
    id: &str,
) -> Result<Authority, CaError> {
    let vault = vault.ok_or(CaError::NotConfigured)?;
    let cas = pki
        .authorities()
        .await
        .map_err(|e| CaError::Internal(e.to_string()))?;
    let find = |id: &str| cas.iter().find(|c| c.id == id);
    let ca = find(id).ok_or(CaError::NotSetUp)?;
    let sealed = ca.sealed_key.as_ref().ok_or(CaError::KeyOffline)?;
    let key = vault
        .open(&format!("ca:{id}"), sealed)
        .map_err(|e| CaError::Internal(e.to_string()))?;
    let mut parents = Vec::new();
    let mut parent = ca.parent_id.as_deref();
    while let Some(p) = parent {
        let pc = find(p).ok_or_else(|| CaError::Internal("incomplete CA hierarchy".into()))?;
        parents.push(CertificateDer::from(pc.cert_der.clone()));
        parent = pc.parent_id.as_deref();
    }
    Authority::from_parts(CertificateDer::from(ca.cert_der.clone()), parents, &key)
        .map_err(|e| CaError::Internal(e.to_string()))
}

/// The CA of component identities (ADR-0162 §2), an intermediate under the root.
pub const WORKLOAD_CA: &str = "workload";

/// Loads an intermediate CA, creating it under the root on first use (the root key must be online
/// then; the console's PKI page shows it like the others).
///
/// # Errors
///
/// Returns why the CA cannot be used or created.
pub async fn intermediate(
    pki: &dyn PkiStore,
    vault: Option<&Vault>,
    id: &str,
    common_name: &str,
    purpose: &str,
) -> Result<Authority, CaError> {
    match load(pki, vault, id).await {
        Err(CaError::NotSetUp) => {}
        loaded => return loaded,
    }
    let root = load(pki, vault, crate::api::ROOT_CA).await?;
    let vault = vault.ok_or(CaError::NotConfigured)?;
    let ca = root
        .new_intermediate(common_name, opngw_pki::KeyAlgorithm::EcdsaP256, 1095)
        .map_err(|e| CaError::Internal(e.to_string()))?;
    let stored = crate::store::StoredCa {
        id: id.into(),
        parent_id: Some(crate::api::ROOT_CA.into()),
        cert_der: ca.cert.to_vec(),
        sealed_key: Some(
            vault
                .seal(&format!("ca:{id}"), &ca.key_pkcs8())
                .map_err(|e| CaError::Internal(e.to_string()))?,
        ),
        crl_number: 0,
        offline_crl: None,
    };
    let entry = crate::audit::AuditEntry::new(None, "pki.ca_create", format!("ca:{id}"))
        .after(serde_json::json!({ "parent": crate::api::ROOT_CA, "purpose": purpose }));
    if pki.add_authority(&stored, entry).await.is_ok() {
        tracing::info!(ca = id, "intermediate CA created");
    }
    // Created here or concurrently by another caller.
    load(pki, Some(vault), id).await
}
