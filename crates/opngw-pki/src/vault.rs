//! Encryption of private keys at rest (envelope encryption with AES-256-GCM, PLAN §7.1, D8).
//!
//! A 256-bit master key encrypts every stored private key. The master key lives in a file with
//! mode 0600 by default; HSM/KMS backends (PKCS#11, Vault) can implement the same seal/open contract.

use std::path::Path;

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};

use crate::PkiError;

/// Master key that seals private keys.
pub struct Vault {
    key: LessSafeKey,
    rng: SystemRandom,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Vault")
    }
}

impl Vault {
    /// Creates a vault from 32 key bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the key does not have 32 bytes.
    pub fn from_key(bytes: &[u8]) -> Result<Self, PkiError> {
        let unbound = UnboundKey::new(&AES_256_GCM, bytes)
            .map_err(|_| PkiError::Vault("master key must have 32 bytes".into()))?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
            rng: SystemRandom::new(),
        })
    }

    /// Loads the master key file or creates it with mode 0600.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or written.
    pub fn load_or_create(path: &Path) -> Result<Self, PkiError> {
        if path.exists() {
            let bytes = std::fs::read(path)
                .map_err(|e| PkiError::Vault(format!("{}: {e}", path.display())))?;
            return Self::from_key(&bytes);
        }
        let mut bytes = [0u8; 32];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| PkiError::Vault("random number generator failed".into()))?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .map_err(|e| PkiError::Vault(format!("{}: {e}", dir.display())))?;
        }
        write_private(path, &bytes)?;
        Self::from_key(&bytes)
    }

    /// Encrypts `plaintext`; `context` (e.g. the key id) is authenticated, so a sealed key cannot be
    /// moved to another record unnoticed. Output: nonce ‖ ciphertext ‖ tag.
    ///
    /// # Errors
    ///
    /// Returns an error if randomness or encryption fails.
    pub fn seal(&self, context: &str, plaintext: &[u8]) -> Result<Vec<u8>, PkiError> {
        let mut nonce = [0u8; NONCE_LEN];
        self.rng
            .fill(&mut nonce)
            .map_err(|_| PkiError::Vault("random number generator failed".into()))?;
        let mut data = plaintext.to_vec();
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(context.as_bytes()),
                &mut data,
            )
            .map_err(|_| PkiError::Vault("encryption failed".into()))?;
        let mut out = nonce.to_vec();
        out.extend(data);
        Ok(out)
    }

    /// Decrypts data produced by [`Vault::seal`] with the same `context`.
    ///
    /// # Errors
    ///
    /// Returns an error if the data was modified, belongs to another context or another master key.
    pub fn open(&self, context: &str, sealed: &[u8]) -> Result<Vec<u8>, PkiError> {
        if sealed.len() < NONCE_LEN {
            return Err(PkiError::Vault("sealed data too short".into()));
        }
        let (nonce, data) = sealed.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce)
            .map_err(|_| PkiError::Vault("invalid nonce".into()))?;
        let mut data = data.to_vec();
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(context.as_bytes()), &mut data)
            .map_err(|_| {
                PkiError::Vault("cannot decrypt (wrong master key or tampered data)".into())
            })?;
        Ok(plain.to_vec())
    }
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), PkiError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| PkiError::Vault(format!("{}: {e}", path.display())))?;
    file.write_all(bytes)
        .map_err(|e| PkiError::Vault(format!("{}: {e}", path.display())))
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), PkiError> {
    std::fs::write(path, bytes).map_err(|e| PkiError::Vault(format!("{}: {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_open_bind_the_context() {
        let vault = Vault::from_key(&[7; 32]).unwrap();
        let sealed = vault.seal("ca:root", b"secret key").unwrap();
        assert_eq!(vault.open("ca:root", &sealed).unwrap(), b"secret key");
        assert!(
            vault.open("ca:other", &sealed).is_err(),
            "context is authenticated"
        );
        let mut tampered = sealed.clone();
        tampered[20] ^= 1;
        assert!(vault.open("ca:root", &tampered).is_err());
        assert!(
            Vault::from_key(&[8; 32])
                .unwrap()
                .open("ca:root", &sealed)
                .is_err()
        );
        assert_ne!(
            vault.seal("ca:root", b"x").unwrap(),
            vault.seal("ca:root", b"x").unwrap(),
            "random nonce"
        );
    }
}
