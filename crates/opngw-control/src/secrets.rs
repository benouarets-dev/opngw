//! Platform-wide secret vault records. Secret values never have a read API.

use opngw_pki::PkiError;
use opngw_pki::vault::Vault;
use time::OffsetDateTime;
use uuid::Uuid;

/// Secret metadata and Vault-encrypted value.
#[derive(Clone)]
pub struct PlatformSecret {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub sealed_value: Vec<u8>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl std::fmt::Debug for PlatformSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PlatformSecret")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("description", &self.description)
            .field("value", &"[sealed]")
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish_non_exhaustive()
    }
}

/// Encrypts a value for this secret ID using an authenticated per-record context.
///
/// # Errors
///
/// Returns the vault's error if encryption fails.
pub fn seal(vault: &Vault, id: Uuid, value: &[u8]) -> Result<Vec<u8>, PkiError> {
    vault.seal(&format!("platform-secret:{id}"), value)
}

/// Opens a stored value for an authorized provider adapter; never expose this through REST.
///
/// # Errors
///
/// Returns the vault's error if the value does not decrypt for this secret.
pub fn open(vault: &Vault, secret: &PlatformSecret) -> Result<Vec<u8>, PkiError> {
    vault.open(
        &format!("platform-secret:{}", secret.id),
        &secret.sealed_value,
    )
}
