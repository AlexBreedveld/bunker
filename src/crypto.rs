use aes_gcm::{
    aead::{Aead, KeyInit, OsRng},
    Aes256Gcm, Key, Nonce,
};
use aes_gcm::aead::rand_core::RngCore;
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroize;

use crate::error::{VaultError, VaultResult};

/// Size constants exposed for consumers that need to pre-allocate buffers
/// or validate data coming out of their own storage layer.
pub const DEK_LENGTH: usize = 32; // AES-256
pub const NONCE_LENGTH: usize = 12; // 96-bit GCM nonce
pub const GCM_TAG_LENGTH: usize = 16; // AES-GCM authentication tag

/// A Data Encryption Key that automatically zeroizes itself on drop.
///
/// Each credential gets its own unique DEK, which is then "wrapped"
/// (encrypted) by a KEK before being persisted.
pub struct Dek {
    key: SecretBox<[u8; DEK_LENGTH]>,
}

impl Dek {
    /// Generate a cryptographically random 256-bit DEK.
    pub fn generate() -> Self {
        let mut key_bytes = [0u8; DEK_LENGTH];
        OsRng.fill_bytes(&mut key_bytes);
        let dek = Self {
            key: SecretBox::new(Box::from(key_bytes)),
        };
        key_bytes.zeroize();
        dek
    }

    /// Reconstruct a DEK from raw bytes (e.g. after unwrapping from KMS).
    ///
    /// The caller is responsible for zeroizing `bytes` afterwards.
    pub fn from_bytes(bytes: &[u8]) -> VaultResult<Self> {
        let key_bytes: [u8; DEK_LENGTH] = bytes.try_into().map_err(|_| {
            VaultError::InvalidKeyLength {
                expected: DEK_LENGTH,
                got: bytes.len(),
            }
        })?;
        Ok(Self {
            key: SecretBox::new(Box::from(key_bytes)),
        })
    }

    /// Encrypt `plaintext`, returning `(ciphertext, nonce)`.
    ///
    /// A fresh random nonce is generated for every call. The returned
    /// ciphertext includes the 16-byte GCM authentication tag.
    pub fn encrypt(&self, plaintext: &[u8]) -> VaultResult<EncryptionOutput> {
        let cipher =
            Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(self.key.expose_secret()));

        let mut nonce_bytes = [0u8; NONCE_LENGTH];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, plaintext)
            .map_err(|_| VaultError::EncryptionFailed)?;

        Ok(EncryptionOutput {
            ciphertext,
            nonce: nonce_bytes.to_vec(),
        })
    }

    /// Decrypt `ciphertext` using the provided `nonce`.
    pub fn decrypt(&self, ciphertext: &[u8], nonce_bytes: &[u8]) -> VaultResult<Vec<u8>> {
        if nonce_bytes.len() != NONCE_LENGTH {
            return Err(VaultError::InvalidNonceLength {
                expected: NONCE_LENGTH,
                got: nonce_bytes.len(),
            });
        }

        let cipher =
            Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(self.key.expose_secret()));
        let nonce = Nonce::from_slice(nonce_bytes);

        cipher
            .decrypt(nonce, ciphertext)
            .map_err(|_| VaultError::DecryptionFailed)
    }

    /// Expose the raw key bytes — **only** use this to pass the DEK
    /// to a KMS for wrapping.
    pub fn as_bytes(&self) -> &[u8; DEK_LENGTH] {
        self.key.expose_secret()
    }
}

/// The output of a [`Dek::encrypt`] call.
#[derive(Debug, Clone)]
pub struct EncryptionOutput {
    /// AES-256-GCM ciphertext including the 16-byte auth tag.
    pub ciphertext: Vec<u8>,
    /// The 12-byte random nonce used for this encryption.
    pub nonce: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_encrypt_decrypt() {
        let dek = Dek::generate();
        let plaintext = b"super-secret-api-key-12345";

        let enc = dek.encrypt(plaintext).unwrap();
        assert_ne!(enc.ciphertext, plaintext);
        assert_eq!(enc.nonce.len(), NONCE_LENGTH);

        let decrypted = dek.decrypt(&enc.ciphertext, &enc.nonce).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn decrypt_with_wrong_key_fails() {
        let dek1 = Dek::generate();
        let dek2 = Dek::generate();
        let enc = dek1.encrypt(b"secret").unwrap();

        let result = dek2.decrypt(&enc.ciphertext, &enc.nonce);
        assert!(result.is_err());
    }

    #[test]
    fn decrypt_with_tampered_ciphertext_fails() {
        let dek = Dek::generate();
        let enc = dek.encrypt(b"secret").unwrap();

        let mut tampered = enc.ciphertext.clone();
        if let Some(byte) = tampered.first_mut() {
            *byte ^= 0xFF;
        }

        let result = dek.decrypt(&tampered, &enc.nonce);
        assert!(result.is_err());
    }

    #[test]
    fn invalid_key_length_rejected() {
        let result = Dek::from_bytes(&[0u8; 16]);
        assert!(matches!(
            result,
            Err(VaultError::InvalidKeyLength { expected: 32, got: 16 })
        ));
    }

    #[test]
    fn invalid_nonce_length_rejected() {
        let dek = Dek::generate();
        let enc = dek.encrypt(b"data").unwrap();
        let result = dek.decrypt(&enc.ciphertext, &[0u8; 8]);
        assert!(matches!(
            result,
            Err(VaultError::InvalidNonceLength { expected: 12, got: 8 })
        ));
    }
}