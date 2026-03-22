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
    /// Unique identifier for this credential.
    pub id: Uuid,

    /// Human-readable name for the service (e.g. `"stripe"`, `"github"`).
    pub service_name: String,

    /// The AES-256-GCM ciphertext of the plaintext credential
    /// (includes the 16-byte auth tag).
    pub encrypted_credential: Vec<u8>,

    /// The DEK encrypted (wrapped) by the KEK.
    pub wrapped_dek: Vec<u8>,

    /// The 12-byte nonce used for the credential encryption.
    pub nonce: Vec<u8>,

    /// Which KEK version was used to wrap the DEK.
    pub kek_version: i32,

    /// When this record was created.
    pub created_at: DateTime<Utc>,

    /// When this record was last modified (e.g. rotation, update).
    pub updated_at: DateTime<Utc>,
}

/// Input for creating a new sealed credential.
/// The [`crate::VaultService`] produces this; the consumer persists it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewSealedCredential {
    pub id: Uuid,
    pub service_name: String,
    pub encrypted_credential: Vec<u8>,
    pub wrapped_dek: Vec<u8>,
    pub nonce: Vec<u8>,
    pub kek_version: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl NewSealedCredential {
    /// Convert into a full [`SealedCredential`] (fields are identical
    /// at creation time).
    pub fn into_sealed(self) -> SealedCredential {
        SealedCredential {
            id: self.id,
            service_name: self.service_name,
            encrypted_credential: self.encrypted_credential,
            wrapped_dek: self.wrapped_dek,
            nonce: self.nonce,
            kek_version: self.kek_version,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

/// Represents an update to the wrapped DEK after KEK rotation.
/// The consumer applies this to their storage layer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotatedCredential {
    /// The ID of the credential that was rotated.
    pub id: Uuid,
    /// The re-wrapped DEK (encrypted with the new KEK).
    pub wrapped_dek: Vec<u8>,
    /// The new KEK version.
    pub kek_version: i32,
    /// Timestamp of the rotation.
    pub updated_at: DateTime<Utc>,
}