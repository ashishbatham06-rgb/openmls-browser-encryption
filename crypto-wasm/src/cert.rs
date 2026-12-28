//! Device certificates and the leaf validation applied at every MLS gate.
//!
//! A device certificate is the exact canonical JSON
//!
//! ```text
//! {"uid":"<uid>","deviceId":"<deviceId>","devicePublicKeyHex":"<64 lowercase hex>","createdAt":"<ISO-8601 UTC>"}
//! ```
//!
//! carried as the MLS `BasicCredential` identity. The user's Ed25519 master
//! key signs `UTF-8("chatlyy.device-cert.v1\n" + canonicalCertJson)`; the raw
//! 64-byte signature travels inside the signed `LeafNode` in the private-use
//! extension `0xF001` as `0x01 || signature` (65 bytes).
//!
//! All signature verification is delegated to `ed25519-dalek`
//! (`verify_strict`); this module contains no cryptographic primitives.

use std::collections::HashMap;

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::error::{err, CryptoError, ErrorCode, Result};
use crate::limits::{
    MAX_CREATED_AT_BYTES, MAX_CREDENTIAL_BYTES, MAX_DEVICE_ID_BYTES, MAX_TRUSTED_KEYS,
    MAX_UID_BYTES,
};

/// RFC 9420 private-use LeafNode extension type carrying the master signature.
pub const CERT_SIG_EXT_TYPE: u16 = 0xF001;
/// Format version byte (byte 0 of the extension payload).
pub const CERT_SIG_EXT_VERSION: u8 = 0x01;
/// Exact extension payload length: 1 version byte + 64 signature bytes.
pub const CERT_SIG_EXT_LEN: usize = 65;
/// Domain-separation prefix of the signing payload.
pub const CERT_SIGNING_PREFIX: &str = "chatlyy.device-cert.v1\n";
/// Length of an Ed25519 public key.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
/// Length of an Ed25519 signature.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// The certified device identity. Field order is the canonical JSON order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceCert {
    /// Owning user id.
    pub uid: String,
    /// Device id, unique per user.
    #[serde(rename = "deviceId")]
    pub device_id: String,
    /// The device's Ed25519 public key (= MLS signature key), 64 lowercase hex.
    #[serde(rename = "devicePublicKeyHex")]
    pub device_public_key_hex: String,
    /// ISO-8601 UTC creation timestamp.
    #[serde(rename = "createdAt")]
    pub created_at: String,
}

impl DeviceCert {
    /// Build a certificate after validating every field.
    pub fn new(
        uid: &str,
        device_id: &str,
        device_public_key: &[u8; ED25519_PUBLIC_KEY_LEN],
        created_at: &str,
    ) -> Result<Self> {
        check_id("uid", uid, MAX_UID_BYTES)?;
        check_id("deviceId", device_id, MAX_DEVICE_ID_BYTES)?;
        check_created_at(created_at)?;
        Ok(Self {
            uid: uid.to_owned(),
            device_id: device_id.to_owned(),
            device_public_key_hex: hex_encode(device_public_key),
            created_at: created_at.to_owned(),
        })
    }

    /// The exact canonical JSON. Because ids may not contain `"`, `\` or
    /// control characters, no JSON escaping is ever needed and the output is
    /// byte-identical to `JSON.stringify` of the same four fields in order.
    pub fn canonical_json(&self) -> String {
        let mut s = String::with_capacity(
            72 + self.uid.len()
                + self.device_id.len()
                + self.device_public_key_hex.len()
                + self.created_at.len(),
        );
        s.push_str("{\"uid\":\"");
        s.push_str(&self.uid);
        s.push_str("\",\"deviceId\":\"");
        s.push_str(&self.device_id);
        s.push_str("\",\"devicePublicKeyHex\":\"");
        s.push_str(&self.device_public_key_hex);
        s.push_str("\",\"createdAt\":\"");
        s.push_str(&self.created_at);
        s.push_str("\"}");
        s
    }

    /// Strictly parse credential bytes: they must be exactly the canonical
    /// JSON of a certificate whose fields all pass validation.
    pub fn parse_canonical(bytes: &[u8]) -> core::result::Result<Self, CertFailure> {
        if bytes.len() > MAX_CREDENTIAL_BYTES {
            return Err(CertFailure::Credential("credential is too large"));
        }
        let cert: DeviceCert = serde_json::from_slice(bytes)
            .map_err(|_| CertFailure::Credential("credential is not the certificate JSON"))?;
        if check_id("uid", &cert.uid, MAX_UID_BYTES).is_err()
            || check_id("deviceId", &cert.device_id, MAX_DEVICE_ID_BYTES).is_err()
            || check_created_at(&cert.created_at).is_err()
            || hex_decode_key(&cert.device_public_key_hex).is_none()
        {
            return Err(CertFailure::Credential(
                "certificate field is not well-formed",
            ));
        }
        if cert.canonical_json().as_bytes() != bytes {
            return Err(CertFailure::Credential(
                "certificate JSON is not in canonical form",
            ));
        }
        Ok(cert)
    }

    /// The device public key bytes named by the certificate.
    pub fn device_public_key(&self) -> Option<[u8; ED25519_PUBLIC_KEY_LEN]> {
        hex_decode_key(&self.device_public_key_hex)
    }
}

/// `UTF-8("chatlyy.device-cert.v1\n" + canonicalCertJson)`.
pub fn signing_payload(canonical_cert_json: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(CERT_SIGNING_PREFIX.len() + canonical_cert_json.len());
    v.extend_from_slice(CERT_SIGNING_PREFIX.as_bytes());
    v.extend_from_slice(canonical_cert_json.as_bytes());
    v
}

/// Build the 65-byte `0xF001` extension payload: `0x01 || masterSignature`.
pub fn cert_sig_extension_payload(
    master_signature: &[u8; ED25519_SIGNATURE_LEN],
) -> [u8; CERT_SIG_EXT_LEN] {
    let mut out = [0u8; CERT_SIG_EXT_LEN];
    out[0] = CERT_SIG_EXT_VERSION;
    out[1..].copy_from_slice(master_signature);
    out
}

fn check_id(name: &str, value: &str, max: usize) -> Result<()> {
    if value.is_empty() {
        return err(ErrorCode::InvalidInput, format!("{name} must not be empty"));
    }
    if value.len() > max {
        return err(ErrorCode::InputTooLarge, format!("{name} is too long"));
    }
    if value
        .chars()
        .any(|c| c.is_control() || c == '"' || c == '\\')
    {
        return err(
            ErrorCode::InvalidInput,
            format!("{name} contains a forbidden character"),
        );
    }
    Ok(())
}

/// Accepts exactly `YYYY-MM-DDTHH:MM:SS[.fraction]Z` (what
/// `Date.prototype.toISOString()` produces), with range-checked fields.
fn check_created_at(value: &str) -> Result<()> {
    let bad = || {
        err(
            ErrorCode::InvalidInput,
            "createdAt must be an ISO-8601 UTC timestamp like 2026-12-28T14:25:00.000Z",
        )
    };
    let b = value.as_bytes();
    if b.len() > MAX_CREATED_AT_BYTES || b.len() < 20 {
        return bad();
    }
    let num = |range: core::ops::Range<usize>| -> Option<u32> {
        let s = b.get(range)?;
        let mut n = 0u32;
        for d in s {
            if !d.is_ascii_digit() {
                return None;
            }
            n = n * 10 + u32::from(d - b'0');
        }
        Some(n)
    };
    let sep = |i: usize, c: u8| b.get(i) == Some(&c);
    let (Some(_year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        num(0..4),
        num(5..7),
        num(8..10),
        num(11..13),
        num(14..16),
        num(17..19),
    ) else {
        return bad();
    };
    if !(sep(4, b'-') && sep(7, b'-') && sep(10, b'T') && sep(13, b':') && sep(16, b':')) {
        return bad();
    }
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return bad();
    }
    let Some(tail) = b.get(19..) else {
        return bad();
    };
    match tail {
        [b'Z'] => Ok(()),
        [b'.', digits @ .., b'Z']
            if !digits.is_empty() && digits.len() <= 9 && digits.iter().all(u8::is_ascii_digit) =>
        {
            Ok(())
        }
        _ => bad(),
    }
}

/// Lowercase hex encoding.
pub fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 0x0F)]));
    }
    s
}

/// Decode exactly 64 lowercase hex characters into 32 bytes.
pub fn hex_decode_key(hex: &str) -> Option<[u8; ED25519_PUBLIC_KEY_LEN]> {
    let b = hex.as_bytes();
    if b.len() != ED25519_PUBLIC_KEY_LEN * 2 {
        return None;
    }
    let nibble = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; ED25519_PUBLIC_KEY_LEN];
    let (pairs, rest) = b.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    for (slot, [hi, lo]) in out.iter_mut().zip(pairs) {
        *slot = (nibble(*hi)? << 4) | nibble(*lo)?;
    }
    Some(out)
}

/// The pinned `uid -> master Ed25519 public key` map.
#[derive(Default)]
pub struct TrustStore {
    keys: HashMap<String, VerifyingKey>,
}

impl TrustStore {
    /// Replace the whole trusted set. Fails (leaving the previous set intact)
    /// if any entry is malformed or a uid is listed with two different keys.
    pub fn replace(&mut self, entries: &[(String, String)]) -> Result<()> {
        if entries.len() > MAX_TRUSTED_KEYS {
            return err(ErrorCode::InputTooLarge, "too many trusted master keys");
        }
        let mut keys: HashMap<String, VerifyingKey> = HashMap::with_capacity(entries.len());
        for (uid, key_hex) in entries {
            check_id("uid", uid, MAX_UID_BYTES)?;
            let Some(raw) = hex_decode_key(key_hex) else {
                return err(
                    ErrorCode::InvalidMasterKey,
                    "masterPublicKeyHex must be 64 lowercase hex characters",
                );
            };
            let Ok(key) = VerifyingKey::from_bytes(&raw) else {
                return err(
                    ErrorCode::InvalidMasterKey,
                    "masterPublicKeyHex is not a valid Ed25519 public key",
                );
            };
            if key.is_weak() {
                return err(
                    ErrorCode::InvalidMasterKey,
                    "masterPublicKeyHex is a weak (small-order) Ed25519 key",
                );
            }
            if let Some(previous) = keys.insert(uid.clone(), key) {
                if previous != key {
                    return err(
                        ErrorCode::InvalidInput,
                        "a uid is listed with two different master keys",
                    );
                }
            }
        }
        self.keys = keys;
        Ok(())
    }

    /// The pinned master key for `uid`, if any.
    pub fn get(&self, uid: &str) -> Option<&VerifyingKey> {
        self.keys.get(uid)
    }

    /// Verify a raw 64-byte master signature over `payload` for `uid`.
    pub fn verify(&self, uid: &str, payload: &[u8], signature: &[u8]) -> VerifyOutcome {
        let Some(key) = self.keys.get(uid) else {
            return VerifyOutcome::NoPinnedKey;
        };
        let Ok(sig_bytes) = <[u8; ED25519_SIGNATURE_LEN]>::try_from(signature) else {
            return VerifyOutcome::BadSignature;
        };
        let signature = Signature::from_bytes(&sig_bytes);
        match key.verify_strict(payload, &signature) {
            Ok(()) => VerifyOutcome::Valid,
            Err(_) => VerifyOutcome::BadSignature,
        }
    }
}

/// Result of a master-signature check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyOutcome {
    /// Signature verifies under the pinned key.
    Valid,
    /// No master key is pinned for the uid.
    NoPinnedKey,
    /// Signature does not verify under the pinned key.
    BadSignature,
}

/// Which MLS gate is running the leaf validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// Gate 1: `addMembers`, every fetched KeyPackage leaf.
    AddMembers,
    /// Gate 2: `joinFromWelcome`, every member of the staged Welcome.
    Welcome,
    /// Gate 3: `process` on a Commit, every added/updated leaf.
    Commit,
    /// Gate 4: `process` on an application message, the sender leaf.
    Application,
}

impl Gate {
    fn label(self) -> &'static str {
        match self {
            Gate::AddMembers => "gate 1 (addMembers)",
            Gate::Welcome => "gate 2 (joinFromWelcome)",
            Gate::Commit => "gate 3 (commit)",
            Gate::Application => "gate 4 (application message)",
        }
    }
}

/// Why a leaf failed validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertFailure {
    /// Rule (a): credential is not a BasicCredential with the canonical JSON.
    Credential(&'static str),
    /// Rule (b): no master key is pinned for the uid.
    UntrustedUid,
    /// Rule (c): leaf signature key differs from the certified device key.
    KeyBinding,
    /// Rule (d): the `0xF001` extension is missing, duplicated or malformed.
    Extension(&'static str),
    /// Rule (e): the master signature does not verify.
    Signature,
}

impl CertFailure {
    /// Convert to the structured error for `gate`.
    ///
    /// At gate 4 a certificate that is structurally sound but no longer
    /// verifies under the currently pinned master key means the key was
    /// rotated: `MASTER_KEY_MISMATCH`. Everything else, at every gate, is
    /// `INVALID_DEVICE_CERT`.
    pub fn into_error(self, gate: Gate) -> CryptoError {
        let (code, detail) = match self {
            CertFailure::Signature if gate == Gate::Application => (
                ErrorCode::MasterKeyMismatch,
                "sender certificate does not verify under the pinned master key",
            ),
            CertFailure::Signature => (
                ErrorCode::InvalidDeviceCert,
                "master signature does not verify",
            ),
            CertFailure::Credential(d) | CertFailure::Extension(d) => {
                (ErrorCode::InvalidDeviceCert, d)
            }
            CertFailure::UntrustedUid => (
                ErrorCode::InvalidDeviceCert,
                "no trusted master key is pinned for this uid",
            ),
            CertFailure::KeyBinding => (
                ErrorCode::InvalidDeviceCert,
                "leaf signature key is not the certified device key",
            ),
        };
        CryptoError::new(code, format!("{}: {detail}", gate.label()))
    }
}

/// The parts of an MLS `LeafNode` that the certificate validation inspects.
#[derive(Debug, Clone)]
pub struct LeafFields<'a> {
    /// Identity bytes of the leaf's `BasicCredential`; `None` if the
    /// credential is not a BasicCredential.
    pub basic_identity: Option<&'a [u8]>,
    /// `leaf_node.signature_key().as_slice()`.
    pub signature_key: &'a [u8],
    /// Every unknown/private-use leaf extension as `(type id, payload)`.
    pub unknown_extensions: Vec<(u16, &'a [u8])>,
    /// Whether `Capabilities.extensions` declares `0xF001`.
    pub declares_cert_sig_capability: bool,
}

/// Apply rules (a)–(e) to one leaf.
pub fn validate_leaf(
    leaf: &LeafFields<'_>,
    trust: &TrustStore,
) -> core::result::Result<DeviceCert, CertFailure> {
    // (a) BasicCredential holding exactly the canonical certificate JSON.
    let identity = leaf.basic_identity.ok_or(CertFailure::Credential(
        "credential is not a BasicCredential",
    ))?;
    let cert = DeviceCert::parse_canonical(identity)?;

    // (b) The uid must have a pinned trusted master key.
    if trust.get(&cert.uid).is_none() {
        return Err(CertFailure::UntrustedUid);
    }

    // (c) Key binding: the leaf's signature key IS the certified device key.
    let certified_key = cert.device_public_key().ok_or(CertFailure::Credential(
        "certificate field is not well-formed",
    ))?;
    if leaf.signature_key != certified_key.as_slice() {
        return Err(CertFailure::KeyBinding);
    }

    // (d) Exactly one 0xF001 extension, 65 bytes, version byte 0x01.
    if !leaf.declares_cert_sig_capability {
        return Err(CertFailure::Extension(
            "leaf capabilities do not declare extension 0xF001",
        ));
    }
    let mut payloads = leaf
        .unknown_extensions
        .iter()
        .filter(|(ty, _)| *ty == CERT_SIG_EXT_TYPE)
        .map(|(_, payload)| *payload);
    let payload = payloads
        .next()
        .ok_or(CertFailure::Extension("extension 0xF001 is missing"))?;
    if payloads.next().is_some() {
        return Err(CertFailure::Extension("extension 0xF001 is duplicated"));
    }
    if payload.len() != CERT_SIG_EXT_LEN {
        return Err(CertFailure::Extension(
            "extension 0xF001 must be exactly 65 bytes",
        ));
    }
    let Some((version, signature)) = payload.split_first() else {
        return Err(CertFailure::Extension(
            "extension 0xF001 must be exactly 65 bytes",
        ));
    };
    if *version != CERT_SIG_EXT_VERSION {
        return Err(CertFailure::Extension(
            "extension 0xF001 has an unsupported version byte",
        ));
    }

    // (e) Master signature over the domain-separated canonical JSON.
    let payload = signing_payload(&cert.canonical_json());
    match trust.verify(&cert.uid, &payload, signature) {
        VerifyOutcome::Valid => Ok(cert),
        VerifyOutcome::NoPinnedKey => Err(CertFailure::UntrustedUid),
        VerifyOutcome::BadSignature => Err(CertFailure::Signature),
    }
}
