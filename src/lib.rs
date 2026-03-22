//! # bunker
//!
//! A storage-agnostic, quantum-resistant credential encryption library
//! using **AES-256-GCM** with **envelope encryption**.
//!
//! ## Design Principles
//!
//! - **No database coupling** — the library produces and consumes plain
//!   data structures. You bring your own storage (Diesel, SQLx, files, etc.).
//! - **No external service coupling** — implement the [`kms::KmsProvider`]
//!   trait to plug in AWS KMS, HashiCorp Vault, Azure Key Vault, or any
//!   HSM. A built-in [`kms::InMemoryKms`] is provided for development.
//! - **Quantum-resistant** — AES-256 retains 128-bit security against
//!   Grover's algorithm. The entire data-path is symmetric; no RSA/ECC
//!   is involved.
//! - **Secure memory handling** — DEKs are zeroized on drop via the
//!   `zeroize` crate; plaintext inputs are zeroized after encryption;
//!   decrypted values are wrapped in `secrecy::Secret`.
//!
//! ## Quick Start
//!
//! ```rust,no_run
//! use std::sync::Arc;
//! use secrecy::ExposeSecret;
//! use bunker::{VaultService, kms::InMemoryKms};
//!
//! # async fn example() -> bunker::error::VaultResult<()> {
//! // 1. Set up a KMS provider
//! let kms = Arc::new(InMemoryKms::from_env()?);
//! let vault = VaultService::new(kms);
//!
//! // 2. Seal a credential (plaintext is zeroized automatically)
//! let mut api_key = b"sk_live_abc123".to_vec();
//! let sealed = vault.seal("stripe", &mut api_key).await?;
//! // → persist `sealed` with your ORM / database client
//!
//! // 3. Unseal a credential
//! let record = sealed.into_sealed(); // simulate loading from DB
//! let secret = vault.unseal(&record).await?;
//! println!("Key length: {}", secret.expose_secret().len());
//! # Ok(())
//! # }
//! ```

pub mod crypto;
pub mod error;
pub mod kms;
pub mod models;
mod service;

// Re-export the main public API at the crate root.
pub use error::{VaultError, VaultResult};
pub use models::{NewSealedCredential, RotatedCredential, SealedCredential};
pub use service::VaultService;
