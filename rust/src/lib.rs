// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cognis Protocol
//! Hybrid X25519 + ML-KEM-768 (FIPS 203) encryption for data at rest.
//!
//! Rust implementation of `cognis-pqc-store`, byte-compatible in both
//! directions with the Python package of the same name (container format v2,
//! key file v2). Crypto: aws-lc-rs (ML-KEM-768, X25519, AES-256-GCM,
//! HKDF-SHA256, SHA-256, SHA3-256, CSPRNG) and the `scrypt` crate for the key
//! file passphrase wrap.
//!
//! Secrets (private keys, shared secrets, derived keys, passphrases) live in
//! `Zeroizing` buffers and are never rendered by `Debug` or error messages.
//! Key file bytes and the base64 private-key fields of key file JSON are
//! wiped too. Best effort only: copies made inside serde_json while parsing,
//! by the allocator on reallocation, or swapped to disk by the OS are out of
//! reach of this crate.
//!
//! `unsafe` is denied everywhere except `fsutil::restrict_to_owner` (Windows
//! owner-only DACL, two Win32 calls).
#![deny(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

pub mod container;
pub mod error;
mod fsutil;
pub mod keys;
pub mod pyjson;

pub use container::{
    decrypt, decrypt_file, encrypt, encrypt_file, file_info, inspect, read_header, stream_decryptor,
    stream_encryptor, EncryptOptions, Header, StreamCipher,
};
pub use error::{Error, Result};
pub use keys::{
    keyfile_info, load_keypair, load_public_key, save_keypair, save_public_key, KeyPair, PublicKey,
    ScryptParams,
};

/// Package version reported by `status`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Honest one-call summary of the active provider (mirrors Python `status()`).
pub fn status() -> serde_json::Value {
    serde_json::json!({
        "library": "cognis-pqc-store",
        "implementation": "rust",
        "version": VERSION,
        "container_format": "cognis-pqc-store/v2",
        "suite": "x25519+ml-kem-768/hkdf-sha256/aes-256-gcm",
        "post_quantum": true,
        "kem": {
            "available": true,
            "provider": "aws-lc-rs",
            "algorithm": "ML-KEM-768",
            "constant_time": true,
        },
        "audited": false,
        "fips_validated": false,
        "note": "Hybrid post-quantum protection following NIST FIPS 203 (implementation not FIPS-validated). Secure while at least one of X25519 and ML-KEM-768 holds. No absolute guarantees, no external audit, no protection for a compromised running machine.",
    })
}
