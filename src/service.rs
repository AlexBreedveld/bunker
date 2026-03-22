use std::sync::Arc;

use chrono::Utc;
use secrecy::SecretBox;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::crypto::Dek;
use crate::error::{VaultError, VaultResult};
use crate::kms::{KmsProvider, WrappedKey};
use crate::models::{NewSealedCredential, RotatedCredential, SealedCredential};

/// The main entry point for credential encryption operations.
///
/// `VaultService` is intentionally storage-agnostic: it encrypts and
/// decrypts credentials and produces data transfer objects that the
/// consumer persists using their own database layer.
///
/// # Example
///
/// ```rust,no_run
/// use std::sync::Arc;
/// use bunker::{VaultService, kms::InMemoryKms};
///
/// # async fn example() -> bunker::error::VaultResult<()> {
/// let kms = Arc::new(InMemoryKms::generate());
/// let vault = VaultService::new(kms);
///
/// // Seal a credential
/// let sealed = vault.seal("stripe", &mut b"sk_live_abc123".to_vec()).await?;
/// // → persist `sealed` to your database
///
/// // Unseal a credential (load from DB first, then pass it in)
/// let secret = vault.unseal(&sealed.into_sealed()).await?;
/// // → use secret.expose_secret()
/// # Ok(())
/// # }
/// ```
pub struct VaultService {
    kms: Arc<dyn KmsProvider>,
}

impl VaultService {
    /// Create a new vault service with the given KMS provider.
    pub fn new(kms: Arc<dyn KmsProvider>) -> Self {
        Self { kms }
    }

    /// Encrypt a plaintext credential and return a sealed record
    /// ready for storage.
    ///
    /// **The input `plaintext` is zeroized before this method returns.**
    pub async fn seal(
        &self,
        service_name: &str,
        plaintext: &mut Vec<u8>,
    ) -> VaultResult<NewSealedCredential> {
        // 1. Generate a unique DEK for this credential
        let dek = Dek::generate();

        // 2. Encrypt the credential with the DEK
        let enc = dek.encrypt(plaintext)?;

        // 3. Wrap the DEK with the KEK via the KMS provider
        let wrapped = self.kms.wrap_key(dek.as_bytes()).await?;

        // 4. Zeroize plaintext — it should never linger in memory
        plaintext.zeroize();

        let now = Utc::now();

        Ok(NewSealedCredential {
            id: Uuid::new_v4(),
            service_name: service_name.to_string(),
            encrypted_credential: enc.ciphertext,
            wrapped_dek: wrapped.ciphertext,
            nonce: enc.nonce,
            kek_version: wrapped.kek_version,
            created_at: now,
            updated_at: now,
        })
    }

    /// Decrypt a sealed credential, returning the plaintext wrapped
    /// in [`Secret`] to prevent accidental logging.
    pub async fn unseal(&self, sealed: &SealedCredential) -> VaultResult<SecretBox<Vec<u8>>> {
        // 1. Unwrap the DEK via the KMS provider
        let wrapped = WrappedKey {
            ciphertext: sealed.wrapped_dek.clone(),
            kek_version: sealed.kek_version,
        };
        let mut dek_bytes = self.kms.unwrap_key(&wrapped).await?;

        // 2. Reconstruct the DEK
        let dek = Dek::from_bytes(&dek_bytes)?;
        dek_bytes.zeroize();

        // 3. Decrypt the credential
        let plaintext = dek.decrypt(&sealed.encrypted_credential, &sealed.nonce)?;

        Ok(SecretBox::new(Box::from(plaintext)))
    }

    /// Re-encrypt a credential's plaintext with a fresh DEK and the
    /// current KEK. Use this when you want to fully rotate the
    /// credential value itself (not just the KEK wrapping).
    ///
    /// **The input `new_plaintext` is zeroized before this method returns.**
    pub async fn update(
        &self,
        existing_id: Uuid,
        service_name: &str,
        new_plaintext: &mut Vec<u8>,
    ) -> VaultResult<NewSealedCredential> {
        let dek = Dek::generate();
        let enc = dek.encrypt(new_plaintext)?;
        let wrapped = self.kms.wrap_key(dek.as_bytes()).await?;

        new_plaintext.zeroize();

        let now = Utc::now();

        Ok(NewSealedCredential {
            id: existing_id,
            service_name: service_name.to_string(),
            encrypted_credential: enc.ciphertext,
            wrapped_dek: wrapped.ciphertext,
            nonce: enc.nonce,
            kek_version: wrapped.kek_version,
            created_at: now, // consumer may choose to keep original
            updated_at: now,
        })
    }

    /// Re-wrap the DEK of a sealed credential with the **current** KEK.
    ///
    /// This is used during KEK rotation: the credential ciphertext
    /// doesn't change, only the wrapped DEK is re-encrypted.
    ///
    /// Returns a [`RotatedCredential`] that the consumer applies to
    /// their storage.
    pub async fn rotate_kek(&self, sealed: &SealedCredential) -> VaultResult<RotatedCredential> {
        // Unwrap with old KEK version
        let old_wrapped = WrappedKey {
            ciphertext: sealed.wrapped_dek.clone(),
            kek_version: sealed.kek_version,
        };
        let mut dek_bytes = self.kms.unwrap_key(&old_wrapped).await?;

        // Re-wrap with current KEK
        let new_wrapped = self.kms.wrap_key(&dek_bytes).await?;
        dek_bytes.zeroize();

        Ok(RotatedCredential {
            id: sealed.id,
            wrapped_dek: new_wrapped.ciphertext,
            kek_version: new_wrapped.kek_version,
            updated_at: Utc::now(),
        })
    }

    /// Batch rotate all credentials that are on an older KEK version.
    ///
    /// The consumer provides all [`SealedCredential`]s they want
    /// evaluated. Only those with a `kek_version` older than the
    /// current one are re-wrapped.
    ///
    /// Returns a vec of [`RotatedCredential`]s that need to be
    /// persisted.
    pub async fn rotate_kek_batch(
        &self,
        credentials: &[SealedCredential],
    ) -> VaultResult<Vec<RotatedCredential>> {
        let current = self.kms.current_kek_version();
        let mut rotated = Vec::new();

        for cred in credentials {
            if cred.kek_version < current {
                let r = self.rotate_kek(cred).await?;
                rotated.push(r);
            }
        }

        Ok(rotated)
    }

    /// Returns the current KEK version from the underlying KMS.
    pub fn current_kek_version(&self) -> i32 {
        self.kms.current_kek_version()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kms::InMemoryKms;
    use secrecy::ExposeSecret;

    fn test_vault() -> VaultService {
        VaultService::new(Arc::new(InMemoryKms::generate()))
    }

    #[tokio::test]
    async fn seal_unseal_roundtrip() {
        let vault = test_vault();
        let original = b"sk_live_super_secret_key_12345";
        let mut plaintext = original.to_vec();

        let sealed = vault.seal("stripe", &mut plaintext).await.unwrap();

        // Plaintext was zeroized
        assert!(plaintext.iter().all(|&b| b == 0));
        assert_eq!(sealed.service_name, "stripe");
        assert_eq!(sealed.kek_version, 1);

        let unsealed = vault.unseal(&sealed.into_sealed()).await.unwrap();
        assert_eq!(unsealed.expose_secret(), original);
    }

    #[tokio::test]
    async fn update_credential() {
        let vault = test_vault();
        let mut old = b"old-key".to_vec();
        let sealed = vault.seal("github", &mut old).await.unwrap();
        let id = sealed.id;

        let mut new = b"new-key".to_vec();
        let updated = vault.update(id, "github", &mut new).await.unwrap();

        assert_eq!(updated.id, id);
        assert!(new.iter().all(|&b| b == 0));

        let unsealed = vault.unseal(&updated.into_sealed()).await.unwrap();
        assert_eq!(unsealed.expose_secret(), b"new-key");
    }

    #[tokio::test]
    async fn kek_rotation() {
        let kms = Arc::new(InMemoryKms::generate());
        let vault = VaultService::new(kms.clone());

        let mut pt = b"my-api-key".to_vec();
        let sealed = vault.seal("svc", &mut pt).await.unwrap().into_sealed();
        assert_eq!(sealed.kek_version, 1);

        // Rotate KEK
        kms.rotate_random().unwrap();
        assert_eq!(kms.current_kek_version(), 2);

        // Re-wrap
        let rotated = vault.rotate_kek(&sealed).await.unwrap();
        assert_eq!(rotated.kek_version, 2);

        // Build the updated sealed credential
        let updated = SealedCredential {
            wrapped_dek: rotated.wrapped_dek,
            kek_version: rotated.kek_version,
            updated_at: rotated.updated_at,
            ..sealed
        };

        // Can still decrypt
        let unsealed = vault.unseal(&updated).await.unwrap();
        assert_eq!(unsealed.expose_secret(), b"my-api-key");
    }

    #[tokio::test]
    async fn batch_rotation_skips_current() {
        let kms = Arc::new(InMemoryKms::generate());
        let vault = VaultService::new(kms.clone());

        let mut pt1 = b"key1".to_vec();
        let mut pt2 = b"key2".to_vec();
        let s1 = vault.seal("a", &mut pt1).await.unwrap().into_sealed();
        let s2 = vault.seal("b", &mut pt2).await.unwrap().into_sealed();

        // No rotation needed yet
        let rotated = vault
            .rotate_kek_batch(&[s1.clone(), s2.clone()])
            .await
            .unwrap();
        assert!(rotated.is_empty());

        // Rotate KEK
        kms.rotate_random().unwrap();

        let rotated = vault.rotate_kek_batch(&[s1, s2]).await.unwrap();
        assert_eq!(rotated.len(), 2);
        assert!(rotated.iter().all(|r| r.kek_version == 2));
    }

    #[tokio::test]
    async fn unseal_wrong_kek_version_fails() {
        let kms = Arc::new(InMemoryKms::generate());
        let vault = VaultService::new(kms.clone());

        let mut pt = b"secret".to_vec();
        let sealed = vault.seal("x", &mut pt).await.unwrap().into_sealed();

        // Simulate a different KMS with a different key
        let other_kms = Arc::new(InMemoryKms::generate());
        let other_vault = VaultService::new(other_kms);

        let result = other_vault.unseal(&sealed).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn empty_plaintext_works() {
        let vault = test_vault();
        let mut pt = Vec::new();
        let sealed = vault.seal("empty", &mut pt).await.unwrap().into_sealed();
        let unsealed = vault.unseal(&sealed).await.unwrap();
        assert!(unsealed.expose_secret().is_empty());
    }

    #[tokio::test]
    async fn large_plaintext_works() {
        let vault = test_vault();
        let mut pt = vec![0xAB; 100_000];
        let original = pt.clone();
        let sealed = vault.seal("big", &mut pt).await.unwrap().into_sealed();
        let unsealed = vault.unseal(&sealed).await.unwrap();
        assert_eq!(unsealed.expose_secret(), &original);
    }
}
