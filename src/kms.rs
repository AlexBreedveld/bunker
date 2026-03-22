use async_trait::async_trait;

use crate::error::{VaultError, VaultResult};

/// The result of wrapping (encrypting) a DEK with a KEK.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct WrappedKey {
    /// The DEK encrypted by the KEK.
    pub ciphertext: Vec<u8>,
    /// Which KEK version was used, to support rotation.
    pub kek_version: i32,
}

/// Trait that consumers must implement to provide KEK management.
///
/// This is the **only** integration point with external key management.
/// Implementations might delegate to AWS KMS, HashiCorp Vault,
/// Azure Key Vault, a local HSM via PKCS#11, or even a simple
/// env-var-based key for development.
///
/// # Contract
///
/// - `wrap_key` must be able to encrypt an arbitrary 32-byte DEK.
/// - `unwrap_key` must correctly decrypt ciphertext produced by
///   `wrap_key`, including ciphertext produced by **previous**
///   KEK versions (to support rotation).
/// - `current_kek_version` must return a monotonically increasing
///   version number when the KEK is rotated.
#[async_trait]
pub trait KmsProvider: Send + Sync {
    /// Encrypt (wrap) a plaintext DEK with the **current** KEK.
    async fn wrap_key(&self, plaintext_key: &[u8]) -> VaultResult<WrappedKey>;

    /// Decrypt (unwrap) a previously wrapped DEK.
    ///
    /// Implementations must handle decrypting with older KEK versions
    /// identified by [`WrappedKey::kek_version`].
    async fn unwrap_key(&self, wrapped: &WrappedKey) -> VaultResult<Vec<u8>>;

    /// The version number of the currently active KEK.
    fn current_kek_version(&self) -> i32;
}

// ──────────────────────────────────────────────────────────────
//  Built-in: in-memory / env-var KEK for development & testing
// ──────────────────────────────────────────────────────────────

use aes_gcm::aead::OsRng;
use aes_gcm::aead::rand_core::RngCore;
use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit},
};
use std::collections::HashMap;
use std::sync::RwLock;

/// A simple in-process KMS backed by one or more AES-256 keys.
///
/// **Suitable for development and testing only.**
/// In production, implement [`KmsProvider`] against a real KMS/HSM.
///
/// Supports multiple KEK versions for rotation testing.
pub struct InMemoryKms {
    keys: RwLock<HashMap<i32, [u8; 32]>>,
    current_version: RwLock<i32>,
}

impl InMemoryKms {
    /// Create a new provider from a single hex-encoded 256-bit key.
    ///
    /// ```
    /// use bunker::kms::InMemoryKms;
    ///
    /// let kms = InMemoryKms::from_hex(
    ///     "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    /// ).unwrap();
    /// ```
    pub fn from_hex(hex_key: &str) -> VaultResult<Self> {
        let bytes = hex::decode(hex_key)
            .map_err(|e| VaultError::KmsError(format!("Invalid hex key: {e}")))?;
        Self::from_bytes(&bytes)
    }

    /// Create a new provider from raw key bytes.
    pub fn from_bytes(key: &[u8]) -> VaultResult<Self> {
        let key_arr: [u8; 32] = key.try_into().map_err(|_| VaultError::InvalidKeyLength {
            expected: 32,
            got: key.len(),
        })?;

        let mut keys = HashMap::new();
        keys.insert(1, key_arr);

        Ok(Self {
            keys: RwLock::new(keys),
            current_version: RwLock::new(1),
        })
    }

    /// Create a provider from the `VAULT_KEK` environment variable.
    pub fn from_env() -> VaultResult<Self> {
        let hex = std::env::var("VAULT_KEK").map_err(|_| {
            VaultError::KmsError(
                "VAULT_KEK environment variable not set (expected 64 hex chars)".into(),
            )
        })?;
        Self::from_hex(&hex)
    }

    /// Generate a new provider with a random key (useful for tests).
    pub fn generate() -> Self {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        let mut keys = HashMap::new();
        keys.insert(1, key);

        Self {
            keys: RwLock::new(keys),
            current_version: RwLock::new(1),
        }
    }

    /// Add a new KEK version and make it the current one.
    /// Returns the new version number.
    pub fn rotate_with_hex(&self, hex_key: &str) -> VaultResult<i32> {
        let bytes = hex::decode(hex_key)
            .map_err(|e| VaultError::KmsError(format!("Invalid hex key: {e}")))?;
        let key_arr: [u8; 32] = bytes.try_into().map_err(|_| {
            VaultError::InvalidKeyLength {
                expected: 32,
                got: 0, // length already lost after try_into
            }
        })?;

        let mut keys = self
            .keys
            .write()
            .map_err(|e| VaultError::KmsError(format!("Lock poisoned: {e}")))?;
        let mut version = self
            .current_version
            .write()
            .map_err(|e| VaultError::KmsError(format!("Lock poisoned: {e}")))?;

        *version += 1;
        keys.insert(*version, key_arr);
        Ok(*version)
    }

    /// Add a new randomly generated KEK version.
    pub fn rotate_random(&self) -> VaultResult<i32> {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        let hex_key = hex::encode(key);
        self.rotate_with_hex(&hex_key)
    }

    fn get_key(&self, version: i32) -> VaultResult<[u8; 32]> {
        let keys = self
            .keys
            .read()
            .map_err(|e| VaultError::KmsError(format!("Lock poisoned: {e}")))?;
        keys.get(&version)
            .copied()
            .ok_or_else(|| VaultError::KmsError(format!("KEK version {version} not found")))
    }
}

#[async_trait]
impl KmsProvider for InMemoryKms {
    async fn wrap_key(&self, plaintext_key: &[u8]) -> VaultResult<WrappedKey> {
        let version = *self
            .current_version
            .read()
            .map_err(|e| VaultError::KmsError(format!("Lock poisoned: {e}")))?;
        let kek = self.get_key(version)?;

        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&kek));

        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);

        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext_key)
            .map_err(|_| VaultError::EncryptionFailed)?;

        // Prepend nonce to ciphertext so unwrap_key is self-contained
        let mut result = Vec::with_capacity(12 + ct.len());
        result.extend_from_slice(&nonce_bytes);
        result.extend_from_slice(&ct);

        Ok(WrappedKey {
            ciphertext: result,
            kek_version: version,
        })
    }

    async fn unwrap_key(&self, wrapped: &WrappedKey) -> VaultResult<Vec<u8>> {
        if wrapped.ciphertext.len() < 12 {
            return Err(VaultError::DecryptionFailed);
        }

        let kek = self.get_key(wrapped.kek_version)?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&kek));

        let (nonce_bytes, ct) = wrapped.ciphertext.split_at(12);

        cipher
            .decrypt(Nonce::from_slice(nonce_bytes), ct)
            .map_err(|_| VaultError::DecryptionFailed)
    }

    fn current_kek_version(&self) -> i32 {
        *self
            .current_version
            .read()
            .unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn wrap_unwrap_roundtrip() {
        let kms = InMemoryKms::generate();
        let dek = [42u8; 32];

        let wrapped = kms.wrap_key(&dek).await.unwrap();
        assert_eq!(wrapped.kek_version, 1);
        assert_ne!(wrapped.ciphertext, dek);

        let unwrapped = kms.unwrap_key(&wrapped).await.unwrap();
        assert_eq!(unwrapped, dek);
    }

    #[tokio::test]
    async fn rotation_preserves_old_keys() {
        let kms = InMemoryKms::generate();
        let dek = [7u8; 32];

        let wrapped_v1 = kms.wrap_key(&dek).await.unwrap();
        assert_eq!(wrapped_v1.kek_version, 1);

        let v2 = kms.rotate_random().unwrap();
        assert_eq!(v2, 2);
        assert_eq!(kms.current_kek_version(), 2);

        // Can still unwrap with old version
        let unwrapped = kms.unwrap_key(&wrapped_v1).await.unwrap();
        assert_eq!(unwrapped, dek);

        // New wraps use new version
        let wrapped_v2 = kms.wrap_key(&dek).await.unwrap();
        assert_eq!(wrapped_v2.kek_version, 2);
    }

    #[tokio::test]
    async fn tampered_wrapped_key_fails() {
        let kms = InMemoryKms::generate();
        let dek = [1u8; 32];

        let mut wrapped = kms.wrap_key(&dek).await.unwrap();
        if let Some(byte) = wrapped.ciphertext.last_mut() {
            *byte ^= 0xFF;
        }

        assert!(kms.unwrap_key(&wrapped).await.is_err());
    }
}
