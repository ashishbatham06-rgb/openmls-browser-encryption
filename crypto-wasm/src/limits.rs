//! Hard byte-size bounds for every untrusted input.
//!
//! All inputs are checked against these limits *before* they are parsed. At
//! the JS boundary the length of a `Uint8Array` / string is checked before its
//! contents are copied into WASM linear memory, so an oversized input cannot
//! be used to exhaust WASM memory.

/// Maximum UTF-8 length of a `uid`.
pub const MAX_UID_BYTES: usize = 128;
/// Maximum UTF-8 length of a `deviceId`.
pub const MAX_DEVICE_ID_BYTES: usize = 128;
/// Maximum UTF-8 length of a `createdAt` timestamp.
pub const MAX_CREATED_AT_BYTES: usize = 40;
/// Maximum UTF-8 length of a `convId` (it becomes the MLS group id).
pub const MAX_CONV_ID_BYTES: usize = 256;
/// Maximum length of a BasicCredential identity (the canonical cert JSON).
pub const MAX_CREDENTIAL_BYTES: usize = 512;
/// Maximum number of entries passed to `setTrustedMasterKeys`.
pub const MAX_TRUSTED_KEYS: usize = 4096;
/// Maximum number of KeyPackages generated per `generateKeyPackages` call.
pub const MAX_KEY_PACKAGES_PER_CALL: usize = 512;
/// Maximum size of one serialized KeyPackage.
pub const MAX_KEY_PACKAGE_BYTES: usize = 8 * 1024;
/// Maximum number of KeyPackages per `addMembers` call.
pub const MAX_ADD_MEMBERS: usize = 256;
/// Maximum number of device ids per `removeMembers` call.
pub const MAX_REMOVE_MEMBERS: usize = 256;
/// Maximum application plaintext per message. Attachments travel as
/// separately encrypted R2 chunks, never through `encrypt`.
pub const MAX_PLAINTEXT_BYTES: usize = 256 * 1024;
/// Maximum size of an incoming MLS message passed to `process`.
pub const MAX_MESSAGE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum size of an incoming Welcome (it embeds the ratchet tree).
pub const MAX_WELCOME_BYTES: usize = 8 * 1024 * 1024;
/// Maximum size of an exported device identity state.
pub const MAX_IDENTITY_STATE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum size of an exported group state.
pub const MAX_GROUP_STATE_BYTES: usize = 64 * 1024 * 1024;
