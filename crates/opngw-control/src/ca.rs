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
