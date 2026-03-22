use thiserror::Error;

/// All errors that `vault_core` can produce.
#[derive(Error, Debug)]
pub enum VaultError {
    #[error("Encryption failed")]
    EncryptionFailed,

    #[error("Decryption failed — data may be corrupted or tampered with")]
    DecryptionFailed,

    #[error("Invalid key length: expected {expected} bytes, got {got}")]
    InvalidKeyLength { expected: usize, got: usize },

    #[error("Invalid nonce length: expected {expected} bytes, got {got}")]
    InvalidNonceLength { expected: usize, got: usize },

    #[error("KMS provider error: {0}")]
    KmsError(String),

    #[error("Credential not found: {0}")]
    NotFound(String),

    #[error("Storage backend error: {0}")]
    StorageError(String),

    #[error("Serialization error: {0}")]
    SerializationError(String),
}

/// Convenience result type used throughout the library.
pub type VaultResult<T> = Result<T, VaultError>;