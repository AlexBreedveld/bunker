# Bunker

A storage-agnostic, quantum-resistant credential encryption library for Rust using **AES-256-GCM** with **envelope
encryption**.

## Overview

`bunker` encrypts sensitive credentials (API keys, tokens, passwords) using a unique Data Encryption Key (DEK) per
credential, which is itself encrypted by a Key Encryption Key (KEK) managed through a pluggable KMS provider.

```
Credential ──► Encrypt with DEK ──► Store ciphertext in DB
│
DEK wrapped by KEK
│
KEK lives in KMS/HSM
```

## Design Principles

- **No database coupling** — produces and consumes plain data structures. Bring your own storage layer.
- **No external service coupling** — implement the `KmsProvider` trait to plug in any KMS/HSM. A built-in `InMemoryKms`
  is provided for development and testing.
- **Quantum-resistant** — AES-256 retains 128-bit security against Grover's algorithm. The entire data path is
  symmetric; no RSA/ECC involved.
- **Secure memory handling** — DEKs are zeroized on drop, plaintext inputs are zeroized after encryption, and decrypted
  values are wrapped in `secrecy::Secret`.

## Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
bunker = { git = "https://git.al3xdev.com/alex/bunker.git" }
```

## Quick Start

```rust
use std::sync::Arc;
use secrecy::ExposeSecret;
use bunker::{VaultService, kms::InMemoryKms};

#[tokio::main]
async fn main() -> bunker::VaultResult<()> {
    // 1. Set up a KMS provider
    let kms = Arc::new(InMemoryKms::generate());
    let vault = VaultService::new(kms);

    // 2. Seal a credential (plaintext is zeroized automatically)
    let mut api_key = b"sk_live_abc123".to_vec();
    let sealed = vault.seal("stripe", &mut api_key).await?;
    assert!(api_key.iter().all(|&b| b == 0)); // zeroized

    // 3. Persist `sealed` to your database (you handle storage)

    // 4. Unseal a credential (load from DB, then pass it in)
    let record = sealed.into_sealed();
    let secret = vault.unseal(&record).await?;
    println!("Decrypted length: {}", secret.expose_secret().len());

    Ok(())
}
```

## KMS Provider

The library requires an implementation of the `KmsProvider` trait to wrap and unwrap DEKs:

```rust
use async_trait::async_trait;
use bunker::kms::{KmsProvider, WrappedKey};
use bunker::VaultResult;

struct MyKmsProvider {
    /* ... */
}

#[async_trait]
impl KmsProvider for MyKmsProvider {
    async fn wrap_key(&self, plaintext_key: &[u8]) -> VaultResult<WrappedKey> {
        // Encrypt the DEK with your KEK (AWS KMS, Vault, HSM, etc.)
        todo!()
    }

    async fn unwrap_key(&self, wrapped: &WrappedKey) -> VaultResult<Vec<u8>> {
        // Decrypt the DEK
        todo!()
    }

    fn current_kek_version(&self) -> i32 {
        // Return the current KEK version number
        todo!()
    }
}
```

For development and testing, use the built-in `InMemoryKms`:

```rust
use bunker::kms::InMemoryKms;

// Random key (tests)
let kms = InMemoryKms::generate();

// From hex string
let kms = InMemoryKms::from_hex("0123456789abcdef...").unwrap();

// From VAULT_KEK environment variable
let kms = InMemoryKms::from_env().unwrap();
```

## KEK Rotation

```rust
use std::sync::Arc;
use bunker::{VaultService, SealedCredential, kms::InMemoryKms};

async fn rotate(
    vault: &VaultService,
    all_credentials: &[SealedCredential],
) -> bunker::VaultResult<()> {
    // Returns only the credentials that were re-wrapped
    let rotated = vault.rotate_kek_batch(all_credentials).await?;

    for item in rotated {
        // Persist item.id, item.wrapped_dek, item.kek_version, item.updated_at
    }

    Ok(())
}
```

## API Summary

| Method                             | Description                                                   |
|------------------------------------|---------------------------------------------------------------|
| `VaultService::seal()`             | Encrypt a credential, zeroize plaintext, return sealed record |
| `VaultService::unseal()`           | Decrypt a sealed credential, return `Secret<Vec<u8>>`         |
| `VaultService::update()`           | Re-encrypt with a new plaintext and fresh DEK                 |
| `VaultService::rotate_kek()`       | Re-wrap a single credential's DEK with the current KEK        |
| `VaultService::rotate_kek_batch()` | Re-wrap all outdated credentials in one call                  |

## Security Properties

| Property           | Implementation                                     |
|--------------------|----------------------------------------------------|
| Encryption         | AES-256-GCM (authenticated encryption)             |
| Quantum resistance | 128-bit post-quantum security (symmetric only)     |
| Key isolation      | Unique DEK per credential                          |
| Nonce safety       | Random 96-bit nonce per encryption                 |
| Memory safety      | `zeroize` on drop for all key material             |
| Secret handling    | `secrecy::Secret` prevents accidental logging      |
| Key rotation       | KEK rotation without re-encrypting credential data |

## Running Tests

```sh
cargo test
```