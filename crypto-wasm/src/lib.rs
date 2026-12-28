//! # chatlyy-crypto-wasm
//!
//! End-to-end encryption engine for Chatlyy Messenger: OpenMLS 0.10.0
//! (RFC 9420) with master-key-certified devices, compiled to WebAssembly.
//!
//! * [`engine::Engine`] is the pure-Rust core (used by native tests).
//! * On `wasm32` the `wasm` module exports the `CryptoEngine` class to JS.
//!
//! No custom cryptography lives in this crate: MLS comes from `openmls`,
//! primitives from `openmls_rust_crypto` (RustCrypto), certificate signatures
//! from `ed25519-dalek`, checksums from `sha2`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::todo, clippy::unimplemented, clippy::dbg_macro)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod cert;
pub mod codec;
pub mod engine;
pub mod error;
pub mod limits;

#[cfg(target_arch = "wasm32")]
pub mod wasm;

pub use cert::{CERT_SIG_EXT_LEN, CERT_SIG_EXT_TYPE, CERT_SIG_EXT_VERSION};
pub use engine::{
    AddMembersOutput, DevicePublicInfo, Engine, MemberInfo, PendingCommit, PreparedDevice,
    Processed, CIPHERSUITE, CIPHERSUITE_NAME,
};
pub use error::{CryptoError, ErrorCode, Result};
