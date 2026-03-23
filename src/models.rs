use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A fully encrypted credential record, ready to be persisted by the
/// consumer's storage layer.
///
/// Every field in this struct is safe to store in a database — the
/// `encrypted_credential` is AES-256-GCM ciphertext and the `wrapped_dek`
/// is itself encrypted by the KEK.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedCredential {
    /// The AES-256-GCM ciphertext of the plaintext credential
    /// (includes the 16-byte auth tag).
    pub encrypted_credential: Vec<u8>,

    /// The DEK encrypted (wrapped) by the KEK.
    pub wrapped_dek: Vec<u8>,

    /// The 12-byte nonce used for the credential encryption.
    pub nonce: Vec<u8>,

    /// Which KEK version was used to wrap the DEK.
    pub kek_version: i32,
}

/// Input for creating a new sealed credential.
/// The [`crate::VaultService`] produces this; the consumer persists it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewSealedCredential {
    pub encrypted_credential: Vec<u8>,
    pub wrapped_dek: Vec<u8>,
    pub nonce: Vec<u8>,
    pub kek_version: i32,
}

impl NewSealedCredential {
    /// Convert into a full [`SealedCredential`] (fields are identical
    /// at creation time).
    pub fn into_sealed(self) -> SealedCredential {
        SealedCredential {
            encrypted_credential: self.encrypted_credential,
            wrapped_dek: self.wrapped_dek,
            nonce: self.nonce,
            kek_version: self.kek_version,
        }
    }
}

/// Represents an update to the wrapped DEK after KEK rotation.
/// The consumer applies this to their storage layer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotatedCredential {
    /// The re-wrapped DEK (encrypted with the new KEK).
    pub wrapped_dek: Vec<u8>,
    /// The new KEK version.
    pub kek_version: i32,
}
