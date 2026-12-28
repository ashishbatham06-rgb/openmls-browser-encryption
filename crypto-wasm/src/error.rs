//! Typed, structured errors.
//!
//! Every fallible engine operation returns [`CryptoError`]. At the JS boundary
//! it becomes an `Error` object carrying `{ code: string, message: string }`.
//! Messages never contain plaintext, private keys, epoch secrets or exported
//! state bytes.

use core::fmt;

/// Stable machine-readable error codes (the `code` field seen by JS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// An argument is malformed (wrong type, empty, bad characters, ...).
    InvalidInput,
    /// An argument exceeds its hard size bound.
    InputTooLarge,
    /// A master public key is not 64 lowercase hex chars / not a valid point.
    InvalidMasterKey,
    /// No trusted master key is pinned for the uid being provisioned.
    NoTrustedMasterKey,
    /// `finalizeDevice` was called without a preceding `prepareDevice`.
    NoPendingDevice,
    /// The master signature does not verify over the pending signing payload.
    InvalidMasterSignature,
    /// The operation needs an active (finalized or imported) device.
    DeviceNotReady,
    /// Exported state: wrong magic header.
    StateBadMagic,
    /// Exported state: unsupported version tag.
    StateBadVersion,
    /// Exported state: SHA-256 trailer mismatch.
    StateBadChecksum,
    /// Exported state: structurally invalid or internally inconsistent.
    StateCorrupt,
    /// Group state belongs to a different device identity.
    IdentityMismatch,
    /// No group is loaded for this `convId`.
    GroupNotFound,
    /// A live group already exists for this `convId`.
    GroupExists,
    /// This device was removed from the group.
    GroupInactive,
    /// A staged commit already exists; merge or clear it first.
    PendingCommitExists,
    /// There is no staged commit to merge.
    NoPendingCommit,
    /// A KeyPackage failed MLS validation.
    InvalidKeyPackage,
    /// A leaf failed the device-certificate validation.
    InvalidDeviceCert,
    /// A sender's certificate no longer verifies under the pinned master key.
    MasterKeyMismatch,
    /// The device is already a member (or listed twice).
    DuplicateMember,
    /// A device id to remove is not a member.
    MemberNotFound,
    /// Bytes are not a well-formed MLS message.
    InvalidMessage,
    /// A well-formed MLS message of the wrong kind for this call.
    UnexpectedMessageType,
    /// The message belongs to a different group than `convId`.
    WrongConvId,
    /// The message could not be decrypted / authenticated.
    DecryptionFailed,
    /// The Welcome could not be processed.
    InvalidWelcome,
    /// No stored KeyPackage matches the Welcome.
    NoMatchingKeyPackage,
    /// A ciphersuite other than the single allowed one was encountered.
    UnsupportedCiphersuite,
    /// An MLS operation failed.
    MlsError,
    /// The engine is already executing a call (re-entrancy).
    EngineBusy,
    /// Unexpected internal failure.
    Internal,
}

impl ErrorCode {
    /// The exact string exposed to JS as `error.code`.
    pub fn as_str(&self) -> &'static str {
        match self {
            ErrorCode::InvalidInput => "INVALID_INPUT",
            ErrorCode::InputTooLarge => "INPUT_TOO_LARGE",
            ErrorCode::InvalidMasterKey => "INVALID_MASTER_KEY",
            ErrorCode::NoTrustedMasterKey => "NO_TRUSTED_MASTER_KEY",
            ErrorCode::NoPendingDevice => "NO_PENDING_DEVICE",
            ErrorCode::InvalidMasterSignature => "INVALID_MASTER_SIGNATURE",
            ErrorCode::DeviceNotReady => "DEVICE_NOT_READY",
            ErrorCode::StateBadMagic => "STATE_BAD_MAGIC",
            ErrorCode::StateBadVersion => "STATE_BAD_VERSION",
            ErrorCode::StateBadChecksum => "STATE_BAD_CHECKSUM",
            ErrorCode::StateCorrupt => "STATE_CORRUPT",
            ErrorCode::IdentityMismatch => "IDENTITY_MISMATCH",
            ErrorCode::GroupNotFound => "GROUP_NOT_FOUND",
            ErrorCode::GroupExists => "GROUP_EXISTS",
            ErrorCode::GroupInactive => "GROUP_INACTIVE",
            ErrorCode::PendingCommitExists => "PENDING_COMMIT_EXISTS",
            ErrorCode::NoPendingCommit => "NO_PENDING_COMMIT",
            ErrorCode::InvalidKeyPackage => "INVALID_KEY_PACKAGE",
            ErrorCode::InvalidDeviceCert => "INVALID_DEVICE_CERT",
            ErrorCode::MasterKeyMismatch => "MASTER_KEY_MISMATCH",
            ErrorCode::DuplicateMember => "DUPLICATE_MEMBER",
            ErrorCode::MemberNotFound => "MEMBER_NOT_FOUND",
            ErrorCode::InvalidMessage => "INVALID_MESSAGE",
            ErrorCode::UnexpectedMessageType => "UNEXPECTED_MESSAGE_TYPE",
            ErrorCode::WrongConvId => "WRONG_CONV_ID",
            ErrorCode::DecryptionFailed => "DECRYPTION_FAILED",
            ErrorCode::InvalidWelcome => "INVALID_WELCOME",
            ErrorCode::NoMatchingKeyPackage => "NO_MATCHING_KEY_PACKAGE",
            ErrorCode::UnsupportedCiphersuite => "UNSUPPORTED_CIPHERSUITE",
            ErrorCode::MlsError => "MLS_ERROR",
            ErrorCode::EngineBusy => "ENGINE_BUSY",
            ErrorCode::Internal => "INTERNAL",
        }
    }
}

/// A structured engine error: `{ code, message }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoError {
    /// Machine-readable code.
    pub code: ErrorCode,
    /// Human-readable description. Never contains secret material.
    pub message: String,
}

impl CryptoError {
    /// Build an error from a code and a message.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for CryptoError {}

/// Result alias used across the crate.
pub type Result<T> = core::result::Result<T, CryptoError>;

/// Shorthand constructor.
pub(crate) fn err<T>(code: ErrorCode, message: impl Into<String>) -> Result<T> {
    Err(CryptoError::new(code, message))
}
