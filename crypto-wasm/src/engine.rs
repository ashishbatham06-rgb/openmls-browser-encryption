//! The engine: device provisioning, MLS group lifecycle and the four
//! certificate gates. Pure Rust, no JS types, so the same code is exercised
//! by native `cargo test` and by the headless-browser WASM tests.
//!
//! Storage model: every group lives in its own `MemoryStorage`, so
//! `exportState(convId)` is a full snapshot of exactly that group (tree,
//! ratchet/epoch secrets, own HPKE keys, staged commit). KeyPackage private
//! keys live in a separate store that is part of the device identity state.

use std::collections::{HashMap, HashSet};
use std::sync::RwLock;

use ed25519_dalek::SigningKey;
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::{
    BasicCredential, Capabilities, Ciphersuite, CredentialType, CredentialWithKey, Extension,
    ExtensionType, Extensions, GroupId, KeyPackage, LeafNode, LeafNodeIndex, LeafNodeParameters,
    MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn,
    MlsMessageOut, OpenMlsCrypto, OpenMlsProvider, PastEpochDeletionPolicy,
    ProcessedMessageContent, ProcessedWelcome, ProtocolMessage, ProtocolVersion, Sender,
    SenderRatchetConfiguration, SignatureScheme, UnknownExtension,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_memory_storage::MemoryStorage;
use openmls_rust_crypto::RustCrypto;
use zeroize::{Zeroize, Zeroizing};

use crate::cert::{
    cert_sig_extension_payload, signing_payload, validate_leaf, DeviceCert, Gate, LeafFields,
    TrustStore, VerifyOutcome, CERT_SIG_EXT_TYPE, ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN,
};
use crate::codec::{open, seal, Reader, Writer};
use crate::error::{err, CryptoError, ErrorCode, Result};
use crate::limits::{
    MAX_ADD_MEMBERS, MAX_CONV_ID_BYTES, MAX_GROUP_STATE_BYTES, MAX_IDENTITY_STATE_BYTES,
    MAX_KEY_PACKAGES_PER_CALL, MAX_KEY_PACKAGE_BYTES, MAX_MESSAGE_BYTES, MAX_PLAINTEXT_BYTES,
    MAX_REMOVE_MEMBERS, MAX_WELCOME_BYTES,
};

/// The only ciphersuite this engine creates, joins or accepts.
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
/// Its RFC 9420 name, exposed to JS as the `ciphersuite` constant.
pub const CIPHERSUITE_NAME: &str = "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519";
/// Application/handshake message padding block size in bytes.
pub const PADDING_SIZE: usize = 128;
/// Number of past epochs whose message secrets are retained.
pub const MAX_PAST_EPOCHS: usize = 5;
/// Sender ratchet: how many generations back a late message may arrive.
pub const OUT_OF_ORDER_TOLERANCE: u32 = 10;
/// Sender ratchet: how far ahead a message generation may jump.
pub const MAXIMUM_FORWARD_DISTANCE: u32 = 1000;

/// Magic header of an exported device identity state.
pub const IDENTITY_STATE_MAGIC: &[u8; 8] = b"CHLYDEV1";
/// Magic header of an exported group state.
pub const GROUP_STATE_MAGIC: &[u8; 8] = b"CHLYGRP1";
/// Version tag of both state formats.
pub const STATE_VERSION: u32 = 1;

/// Result of `prepareDevice`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedDevice {
    /// Owning user id.
    pub uid: String,
    /// Device id.
    pub device_id: String,
    /// Device Ed25519 public key, 64 lowercase hex.
    pub device_public_key_hex: String,
    /// ISO-8601 UTC creation time.
    pub created_at: String,
    /// The exact canonical certificate JSON.
    pub canonical_cert_json: String,
    /// `UTF-8("chatlyy.device-cert.v1\n" + canonicalCertJson)`: the bytes the
    /// master key must sign.
    pub signing_payload: Vec<u8>,
}

/// Result of `finalizeDevice`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePublicInfo {
    /// Device id.
    pub device_id: String,
    /// Device Ed25519 public key.
    pub device_public_key: Vec<u8>,
    /// MLS signature public key (the same Ed25519 key).
    pub signature_public_key: Vec<u8>,
}

/// One group member as reported by `listMembers`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberInfo {
    /// Owning user id.
    pub uid: String,
    /// Device id.
    pub device_id: String,
    /// The member's MLS signature public key.
    pub signature_public_key: Vec<u8>,
    /// Leaf index in the ratchet tree.
    pub leaf_index: u32,
}

/// Result of `addMembers`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddMembersOutput {
    /// The staged (not yet merged) commit, as a serialized MLSMessage.
    pub commit: Vec<u8>,
    /// The Welcome for the added devices, as a serialized MLSMessage.
    pub welcome: Vec<u8>,
}

/// A staged commit that has not been merged or cleared yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingCommit {
    /// The epoch the commit was created in.
    pub base_epoch: u64,
    /// The exact commit bytes to (re)send.
    pub commit: Vec<u8>,
    /// The exact Welcome bytes, if the commit added members.
    pub welcome: Option<Vec<u8>>,
}

/// Result of `process`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Processed {
    /// A decrypted application message from a certified sender.
    Application {
        /// Sender user id.
        sender_uid: String,
        /// Sender device id.
        sender_device_id: String,
        /// Epoch the message was encrypted in.
        epoch: u64,
        /// The decrypted plaintext.
        plaintext: Vec<u8>,
    },
    /// A commit that passed gate 3 and was merged.
    Commit {
        /// The group's epoch after the merge.
        epoch: u64,
        /// Device ids added by the commit.
        added_device_ids: Vec<String>,
        /// Device ids removed by the commit.
        removed_device_ids: Vec<String>,
    },
    /// A message that changes nothing (e.g. a standalone proposal).
    Ignored {
        /// Why it was ignored.
        reason: String,
    },
}

struct Provider<'a> {
    crypto: &'a RustCrypto,
    storage: &'a MemoryStorage,
}

impl OpenMlsProvider for Provider<'_> {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = MemoryStorage;

    fn storage(&self) -> &Self::StorageProvider {
        self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        self.crypto
    }
}

/// A device key pair plus the certificate that names it.
struct DeviceKeys {
    /// Ed25519 private seed. Zeroized on drop. Never returned by any API
    /// except inside `exportDeviceIdentityState`.
    seed: Zeroizing<Vec<u8>>,
    public: [u8; ED25519_PUBLIC_KEY_LEN],
    cert: DeviceCert,
    cert_json: String,
}

impl DeviceKeys {
    /// Rebuild from stored parts, checking that everything is consistent.
    fn from_parts(seed: Zeroizing<Vec<u8>>, cert_json: String) -> Result<Self> {
        let corrupt = |m: &str| CryptoError::new(ErrorCode::StateCorrupt, m);
        let signing_key = SigningKey::try_from(seed.as_slice())
            .map_err(|_| corrupt("stored device key is malformed"))?;
        let public = signing_key.verifying_key().to_bytes();
        let cert = DeviceCert::parse_canonical(cert_json.as_bytes())
            .map_err(|_| corrupt("stored device certificate is malformed"))?;
        if cert.device_public_key() != Some(public) {
            return Err(corrupt(
                "stored device certificate does not match the device key",
            ));
        }
        Ok(Self {
            seed,
            public,
            cert,
            cert_json,
        })
    }
}

struct ActiveDevice {
    keys: DeviceKeys,
    master_signature: [u8; ED25519_SIGNATURE_LEN],
    signer: SignatureKeyPair,
}

impl ActiveDevice {
    fn new(keys: DeviceKeys, master_signature: [u8; ED25519_SIGNATURE_LEN]) -> Self {
        let signer = SignatureKeyPair::from_raw(
            SignatureScheme::ED25519,
            keys.seed.to_vec(),
            keys.public.to_vec(),
        );
        Self {
            keys,
            master_signature,
            signer,
        }
    }

    fn credential_with_key(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(self.keys.cert_json.as_bytes().to_vec()).into(),
            signature_key: self.keys.public.to_vec().into(),
        }
    }

    /// The `0xF001` LeafNode extension carrying the master signature.
    fn leaf_extensions(&self) -> Result<Extensions<LeafNode>> {
        Extensions::single(Extension::Unknown(
            CERT_SIG_EXT_TYPE,
            UnknownExtension(cert_sig_extension_payload(&self.master_signature).to_vec()),
        ))
        .map_err(|_| internal("could not build the certificate extension"))
    }
}

struct GroupSlot {
    storage: MemoryStorage,
    group: MlsGroup,
    pending: Option<PendingCommit>,
}

impl Drop for GroupSlot {
    fn drop(&mut self) {
        wipe_storage(&self.storage);
    }
}

/// The Chatlyy MLS engine. One instance per dedicated Web Worker.
pub struct Engine {
    crypto: RustCrypto,
    trust: TrustStore,
    active: Option<ActiveDevice>,
    pending_device: Option<DeviceKeys>,
    key_packages: MemoryStorage,
    groups: HashMap<String, GroupSlot>,
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        wipe_storage(&self.key_packages);
    }
}

fn internal(message: &str) -> CryptoError {
    CryptoError::new(ErrorCode::Internal, message)
}

fn mls_error(context: &str, e: impl core::fmt::Display) -> CryptoError {
    CryptoError::new(ErrorCode::MlsError, format!("{context}: {e}"))
}

/// Capabilities advertised by every leaf this engine creates.
fn capabilities() -> Capabilities {
    Capabilities::builder()
        .ciphersuites(vec![CIPHERSUITE])
        .extensions(vec![
            ExtensionType::Unknown(CERT_SIG_EXT_TYPE),
            ExtensionType::LastResort,
        ])
        .credentials(vec![CredentialType::Basic])
        .build()
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .padding_size(PADDING_SIZE)
        .set_past_epoch_deletion_policy(PastEpochDeletionPolicy::MaxEpochs(MAX_PAST_EPOCHS))
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(
            OUT_OF_ORDER_TOLERANCE,
            MAXIMUM_FORWARD_DISTANCE,
        ))
        .use_ratchet_tree_extension(true)
        .build()
}

fn check_conv_id(conv_id: &str) -> Result<()> {
    if conv_id.is_empty() {
        return err(ErrorCode::InvalidInput, "convId must not be empty");
    }
    if conv_id.len() > MAX_CONV_ID_BYTES {
        return err(ErrorCode::InputTooLarge, "convId is too long");
    }
    Ok(())
}

fn check_len(name: &str, len: usize, max: usize) -> Result<()> {
    if len > max {
        return err(
            ErrorCode::InputTooLarge,
            format!("{name} exceeds the {max}-byte limit"),
        );
    }
    Ok(())
}

fn message_bytes(message: &MlsMessageOut) -> Result<Vec<u8>> {
    message
        .to_bytes()
        .map_err(|_| internal("could not serialize an MLS message"))
}

/// Best-effort zeroization of every value held by a storage.
fn wipe_storage(storage: &MemoryStorage) {
    if let Ok(mut values) = storage.values.write() {
        for value in values.values_mut() {
            value.zeroize();
        }
        values.clear();
    }
}

/// A temporary copy of a storage map that is zeroized when dropped.
struct SecretMap(HashMap<Vec<u8>, Vec<u8>>);

impl Drop for SecretMap {
    fn drop(&mut self) {
        for value in self.0.values_mut() {
            value.zeroize();
        }
    }
}

/// A temporary storage that is zeroized when dropped.
struct ScratchStorage(MemoryStorage);

impl Drop for ScratchStorage {
    fn drop(&mut self) {
        wipe_storage(&self.0);
    }
}

fn read_map(storage: &MemoryStorage) -> Result<SecretMap> {
    storage
        .values
        .read()
        .map(|guard| SecretMap(guard.clone()))
        .map_err(|_| internal("storage lock is poisoned"))
}

fn storage_from(map: HashMap<Vec<u8>, Vec<u8>>) -> MemoryStorage {
    MemoryStorage {
        values: RwLock::new(map),
    }
}

/// Run rules (a)–(e) on an MLS leaf for the given gate.
fn check_leaf(leaf: &LeafNode, trust: &TrustStore, gate: Gate) -> Result<DeviceCert> {
    let credential = leaf.credential();
    let basic = if credential.credential_type() == CredentialType::Basic {
        BasicCredential::try_from(credential.clone()).ok()
    } else {
        None
    };
    let unknown_extensions = leaf
        .extensions()
        .iter()
        .filter_map(|extension| match extension {
            Extension::Unknown(ty, UnknownExtension(payload)) => Some((*ty, payload.as_slice())),
            _ => None,
        })
        .collect();
    let fields = LeafFields {
        basic_identity: basic.as_ref().map(BasicCredential::identity),
        signature_key: leaf.signature_key().as_slice(),
        unknown_extensions,
        declares_cert_sig_capability: leaf
            .capabilities()
            .extensions()
            .contains(&ExtensionType::Unknown(CERT_SIG_EXT_TYPE)),
    };
    validate_leaf(&fields, trust).map_err(|failure| failure.into_error(gate))
}

/// Read the certificate of a leaf that already passed a gate when it entered
/// the group (used for reporting only, never for trust decisions).
fn member_cert(leaf: &LeafNode) -> Result<DeviceCert> {
    let basic = BasicCredential::try_from(leaf.credential().clone())
        .map_err(|_| internal("member credential is not a BasicCredential"))?;
    DeviceCert::parse_canonical(basic.identity())
        .map_err(|_| internal("member credential is not a device certificate"))
}

impl Engine {
    /// Create an empty engine. The CSPRNG is seeded from the platform RNG
    /// (`crypto.getRandomValues` in the browser).
    pub fn new() -> Self {
        Self {
            crypto: RustCrypto::default(),
            trust: TrustStore::default(),
            active: None,
            pending_device: None,
            key_packages: MemoryStorage::default(),
            groups: HashMap::new(),
        }
    }

    // ------------------------------------------------------------------
    // Trust & device provisioning
    // ------------------------------------------------------------------

    /// Replace the pinned `uid -> master public key` set.
    pub fn set_trusted_master_keys(&mut self, entries: &[(String, String)]) -> Result<()> {
        self.trust.replace(entries)
    }

    /// Step 1 of provisioning: generate the device Ed25519 key pair inside
    /// the engine and return the payload the master key has to sign. The
    /// private key stays in the pending slot and is never returned.
    pub fn prepare_device(
        &mut self,
        uid: &str,
        device_id: &str,
        created_at: &str,
    ) -> Result<PreparedDevice> {
        let (private, public) = self
            .crypto
            .signature_key_gen(SignatureScheme::ED25519)
            .map_err(|_| internal("device key generation failed"))?;
        let seed = Zeroizing::new(private);
        let public: [u8; ED25519_PUBLIC_KEY_LEN] = public
            .as_slice()
            .try_into()
            .map_err(|_| internal("device key generation returned a malformed key"))?;
        let cert = DeviceCert::new(uid, device_id, &public, created_at)?;
        let cert_json = cert.canonical_json();
        // Cross-check the provider output before trusting it.
        let keys = DeviceKeys::from_parts(seed, cert_json)
            .map_err(|_| internal("device key generation returned an inconsistent key"))?;

        let prepared = PreparedDevice {
            uid: keys.cert.uid.clone(),
            device_id: keys.cert.device_id.clone(),
            device_public_key_hex: keys.cert.device_public_key_hex.clone(),
            created_at: keys.cert.created_at.clone(),
            canonical_cert_json: keys.cert_json.clone(),
            signing_payload: signing_payload(&keys.cert_json),
        };
        self.pending_device = Some(keys);
        Ok(prepared)
    }

    /// Step 2 of provisioning: verify the raw 64-byte master signature over
    /// the pending signing payload and activate the device. On any failure
    /// the active device (if any) is left untouched.
    ///
    /// Activating a device with a different key drops the KeyPackage store
    /// and all loaded groups, because they are bound to the previous key.
    pub fn finalize_device(&mut self, master_signature: &[u8]) -> Result<DevicePublicInfo> {
        let Some(pending) = self.pending_device.as_ref() else {
            return err(
                ErrorCode::NoPendingDevice,
                "prepareDevice must be called first",
            );
        };
        let Ok(signature) = <[u8; ED25519_SIGNATURE_LEN]>::try_from(master_signature) else {
            return err(
                ErrorCode::InvalidMasterSignature,
                "masterSignature must be exactly 64 bytes",
            );
        };
        let payload = signing_payload(&pending.cert_json);
        match self.trust.verify(&pending.cert.uid, &payload, &signature) {
            VerifyOutcome::Valid => {}
            VerifyOutcome::NoPinnedKey => {
                return err(
                    ErrorCode::NoTrustedMasterKey,
                    "no trusted master key is pinned for the pending uid",
                )
            }
            VerifyOutcome::BadSignature => {
                return err(
                    ErrorCode::InvalidMasterSignature,
                    "masterSignature does not verify over the signing payload",
                )
            }
        }
        let Some(keys) = self.pending_device.take() else {
            return err(
                ErrorCode::NoPendingDevice,
                "prepareDevice must be called first",
            );
        };
        let same_key = self
            .active
            .as_ref()
            .is_some_and(|active| active.keys.public == keys.public);
        if !same_key {
            wipe_storage(&self.key_packages);
            self.groups.clear();
        }
        let active = ActiveDevice::new(keys, signature);
        let info = DevicePublicInfo {
            device_id: active.keys.cert.device_id.clone(),
            device_public_key: active.keys.public.to_vec(),
            signature_public_key: active.keys.public.to_vec(),
        };
        self.active = Some(active);
        Ok(info)
    }

    /// Serialize the device identity: active device (key pair, certificate
    /// JSON, master signature), any pending slot and the KeyPackage private
    /// key store. Contains private keys: encrypt before persisting.
    pub fn export_device_identity_state(&self) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        match &self.active {
            Some(active) => {
                w.u8(1);
                w.bytes(active.keys.seed.as_slice())?;
                w.bytes(active.keys.cert_json.as_bytes())?;
                w.bytes(&active.master_signature)?;
            }
            None => w.u8(0),
        }
        match &self.pending_device {
            Some(pending) => {
                w.u8(1);
                w.bytes(pending.seed.as_slice())?;
                w.bytes(pending.cert_json.as_bytes())?;
            }
            None => w.u8(0),
        }
        let key_packages = Zeroizing::new(read_map_flat(&self.key_packages)?);
        w.bytes(key_packages.as_slice())?;
        let payload = Zeroizing::new(w.finish());
        Ok(seal(
            IDENTITY_STATE_MAGIC,
            STATE_VERSION,
            payload.as_slice(),
        ))
    }

    /// Restore a device identity exported by
    /// [`Engine::export_device_identity_state`]. Fails closed on a bad
    /// header, version, checksum or any inconsistency, leaving the engine
    /// unchanged. If a master key is pinned for the uid, the stored master
    /// signature must verify under it.
    pub fn import_device_identity_state(&mut self, state: &[u8]) -> Result<()> {
        let payload = open(
            IDENTITY_STATE_MAGIC,
            STATE_VERSION,
            state,
            MAX_IDENTITY_STATE_BYTES,
        )?;
        let mut r = Reader::new(payload);
        let active = if r.flag()? {
            let seed = Zeroizing::new(r.bytes()?.to_vec());
            let cert_json = r.string()?;
            let signature: [u8; ED25519_SIGNATURE_LEN] = r.array()?;
            let keys = DeviceKeys::from_parts(seed, cert_json)?;
            if self.trust.get(&keys.cert.uid).is_some() {
                let payload = signing_payload(&keys.cert_json);
                if self.trust.verify(&keys.cert.uid, &payload, &signature) != VerifyOutcome::Valid {
                    return err(
                        ErrorCode::MasterKeyMismatch,
                        "stored device certificate does not verify under the pinned master key",
                    );
                }
            }
            Some(ActiveDevice::new(keys, signature))
        } else {
            None
        };
        let pending = if r.flag()? {
            let seed = Zeroizing::new(r.bytes()?.to_vec());
            let cert_json = r.string()?;
            Some(DeviceKeys::from_parts(seed, cert_json)?)
        } else {
            None
        };
        let mut kp_reader = Reader::new(r.bytes()?);
        let key_packages = kp_reader.map()?;
        kp_reader.finish()?;
        r.finish()?;

        let same_key = match (&self.active, &active) {
            (Some(old), Some(new)) => old.keys.public == new.keys.public,
            _ => false,
        };
        if !same_key {
            self.groups.clear();
        }
        self.active = active;
        self.pending_device = pending;
        wipe_storage(&self.key_packages);
        self.key_packages = storage_from(key_packages);
        Ok(())
    }

    /// Generate `n` KeyPackages (each a serialized MLSMessage). The final one
    /// is marked last-resort, so `generateKeyPackages(101)` yields 100
    /// one-time KeyPackages plus 1 last-resort KeyPackage. Their private keys
    /// are kept in the identity state: re-persist it after this call.
    pub fn generate_key_packages(&mut self, n: usize) -> Result<Vec<Vec<u8>>> {
        if n == 0 {
            return err(ErrorCode::InvalidInput, "n must be at least 1");
        }
        if n > MAX_KEY_PACKAGES_PER_CALL {
            return err(ErrorCode::InputTooLarge, "too many KeyPackages requested");
        }
        let Some(active) = self.active.as_ref() else {
            return err(ErrorCode::DeviceNotReady, "no active device");
        };
        let provider = Provider {
            crypto: &self.crypto,
            storage: &self.key_packages,
        };
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let mut builder = KeyPackage::builder()
                .leaf_node_capabilities(capabilities())
                .leaf_node_extensions(active.leaf_extensions()?);
            if i + 1 == n {
                builder = builder.mark_as_last_resort();
            }
            let bundle = builder
                .build(
                    CIPHERSUITE,
                    &provider,
                    &active.signer,
                    active.credential_with_key(),
                )
                .map_err(|e| mls_error("KeyPackage generation failed", e))?;
            out.push(message_bytes(&MlsMessageOut::from(
                bundle.key_package().clone(),
            ))?);
        }
        Ok(out)
    }

    // ------------------------------------------------------------------
    // Group lifecycle
    // ------------------------------------------------------------------

    /// Create a new group whose MLS group id is `convId`.
    pub fn create_group(&mut self, conv_id: &str) -> Result<()> {
        check_conv_id(conv_id)?;
        let Some(active) = self.active.as_ref() else {
            return err(ErrorCode::DeviceNotReady, "no active device");
        };
        if self.groups.contains_key(conv_id) {
            return err(
                ErrorCode::GroupExists,
                "a group already exists for this convId",
            );
        }
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .padding_size(PADDING_SIZE)
            .set_past_epoch_deletion_policy(PastEpochDeletionPolicy::MaxEpochs(MAX_PAST_EPOCHS))
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(
                OUT_OF_ORDER_TOLERANCE,
                MAXIMUM_FORWARD_DISTANCE,
            ))
            .use_ratchet_tree_extension(true)
            .capabilities(capabilities())
            .with_leaf_node_extensions(active.leaf_extensions()?)
            .map_err(|e| mls_error("group creation failed", e))?
            .build();
        let storage = MemoryStorage::default();
        let group = {
            let provider = Provider {
                crypto: &self.crypto,
                storage: &storage,
            };
            MlsGroup::new_with_group_id(
                &provider,
                &active.signer,
                &config,
                GroupId::from_slice(conv_id.as_bytes()),
                active.credential_with_key(),
            )
            .map_err(|e| mls_error("group creation failed", e))?
        };
        self.groups.insert(
            conv_id.to_owned(),
            GroupSlot {
                storage,
                group,
                pending: None,
            },
        );
        Ok(())
    }

    /// Stage a commit adding the given KeyPackages. **Gate 1** validates every
    /// KeyPackage leaf before anything is staged. The commit is NOT merged:
    /// persist `exportState`, send it, then call `mergePendingCommit` or
    /// `clearPendingCommit`.
    pub fn add_members(
        &mut self,
        conv_id: &str,
        key_packages: &[Vec<u8>],
    ) -> Result<AddMembersOutput> {
        check_conv_id(conv_id)?;
        if key_packages.is_empty() {
            return err(ErrorCode::InvalidInput, "keyPackages must not be empty");
        }
        if key_packages.len() > MAX_ADD_MEMBERS {
            return err(ErrorCode::InputTooLarge, "too many KeyPackages");
        }
        for bytes in key_packages {
            check_len("KeyPackage", bytes.len(), MAX_KEY_PACKAGE_BYTES)?;
        }
        let Engine {
            crypto,
            trust,
            active,
            groups,
            ..
        } = self;
        let Some(active) = active.as_ref() else {
            return err(ErrorCode::DeviceNotReady, "no active device");
        };
        let slot = operational_slot(groups, conv_id)?;

        let mut seen: HashSet<Vec<u8>> = slot
            .group
            .members()
            .map(|member| member.signature_key)
            .collect();
        let mut device_ids = member_device_ids(&slot.group, &[])?;
        let mut validated = Vec::with_capacity(key_packages.len());
        for bytes in key_packages {
            let invalid = |m: &str| CryptoError::new(ErrorCode::InvalidKeyPackage, m);
            let message = MlsMessageIn::tls_deserialize_exact(bytes.as_slice())
                .map_err(|_| invalid("KeyPackage bytes are malformed"))?;
            let MlsMessageBodyIn::KeyPackage(key_package_in) = message.extract() else {
                return Err(invalid("MLS message is not a KeyPackage"));
            };
            let key_package = key_package_in
                .validate(crypto, ProtocolVersion::Mls10)
                .map_err(|e| {
                    CryptoError::new(
                        ErrorCode::InvalidKeyPackage,
                        format!("KeyPackage failed MLS validation: {e}"),
                    )
                })?;
            if key_package.ciphersuite() != CIPHERSUITE {
                return err(
                    ErrorCode::UnsupportedCiphersuite,
                    "KeyPackage uses a ciphersuite that is not allowed",
                );
            }
            // Gate 1.
            let cert = check_leaf(key_package.leaf_node(), trust, Gate::AddMembers)?;
            if !device_ids.insert(cert.device_id)
                || !seen.insert(key_package.leaf_node().signature_key().as_slice().to_vec())
            {
                return err(
                    ErrorCode::DuplicateMember,
                    "device is already a member or listed twice",
                );
            }
            validated.push(key_package);
        }

        let base_epoch = slot.group.epoch().as_u64();
        let provider = Provider {
            crypto,
            storage: &slot.storage,
        };
        let (commit, welcome, _group_info) = slot
            .group
            .add_members(&provider, &active.signer, &validated)
            .map_err(|e| mls_error("addMembers failed", e))?;
        let commit = message_bytes(&commit)?;
        let welcome = message_bytes(&welcome)?;
        slot.pending = Some(PendingCommit {
            base_epoch,
            commit: commit.clone(),
            welcome: Some(welcome.clone()),
        });
        Ok(AddMembersOutput { commit, welcome })
    }

    /// Stage a commit removing every leaf whose certificate carries one of
    /// `deviceIds`. Returns the staged commit bytes.
    pub fn remove_members(&mut self, conv_id: &str, device_ids: &[String]) -> Result<Vec<u8>> {
        check_conv_id(conv_id)?;
        if device_ids.is_empty() {
            return err(ErrorCode::InvalidInput, "deviceIds must not be empty");
        }
        if device_ids.len() > MAX_REMOVE_MEMBERS {
            return err(ErrorCode::InputTooLarge, "too many deviceIds");
        }
        let Engine {
            crypto,
            active,
            groups,
            ..
        } = self;
        let Some(active) = active.as_ref() else {
            return err(ErrorCode::DeviceNotReady, "no active device");
        };
        let slot = operational_slot(groups, conv_id)?;

        let mut wanted: HashSet<&str> = device_ids.iter().map(String::as_str).collect();
        let mut indices: Vec<LeafNodeIndex> = Vec::new();
        for member in slot.group.members() {
            let Some(leaf) = slot.group.public_group().leaf(member.index) else {
                continue;
            };
            let cert = member_cert(leaf)?;
            if device_ids.contains(&cert.device_id) {
                wanted.remove(cert.device_id.as_str());
                indices.push(member.index);
            }
        }
        if !wanted.is_empty() {
            return err(
                ErrorCode::MemberNotFound,
                "a deviceId is not a member of the group",
            );
        }
        if indices.contains(&slot.group.own_leaf_index()) {
            return err(
                ErrorCode::InvalidInput,
                "a device cannot remove itself with removeMembers",
            );
        }

        let base_epoch = slot.group.epoch().as_u64();
        let provider = Provider {
            crypto,
            storage: &slot.storage,
        };
        let (commit, _welcome, _group_info) = slot
            .group
            .remove_members(&provider, &active.signer, &indices)
            .map_err(|e| mls_error("removeMembers failed", e))?;
        let commit = message_bytes(&commit)?;
        slot.pending = Some(PendingCommit {
            base_epoch,
            commit: commit.clone(),
            welcome: None,
        });
        Ok(commit)
    }

    /// Stage a self-update commit: fresh HPKE leaf key and path secrets
    /// (post-compromise security). The new leaf keeps the certificate and the
    /// `0xF001` extension. Returns the staged commit bytes.
    pub fn self_update(&mut self, conv_id: &str) -> Result<Vec<u8>> {
        check_conv_id(conv_id)?;
        let Engine {
            crypto,
            active,
            groups,
            ..
        } = self;
        let Some(active) = active.as_ref() else {
            return err(ErrorCode::DeviceNotReady, "no active device");
        };
        let slot = operational_slot(groups, conv_id)?;
        let base_epoch = slot.group.epoch().as_u64();
        let provider = Provider {
            crypto,
            storage: &slot.storage,
        };
        let bundle = slot
            .group
            .self_update(&provider, &active.signer, LeafNodeParameters::default())
            .map_err(|e| mls_error("selfUpdate failed", e))?;
        let commit = message_bytes(bundle.commit())?;
        slot.pending = Some(PendingCommit {
            base_epoch,
            commit: commit.clone(),
            welcome: None,
        });
        Ok(commit)
    }

    /// Whether a staged commit is waiting to be merged or cleared.
    pub fn has_pending_commit(&self, conv_id: &str) -> Result<bool> {
        check_conv_id(conv_id)?;
        let slot = self.slot(conv_id)?;
        Ok(slot.group.pending_commit().is_some())
    }

    /// The staged commit (exact bytes to resend), if any.
    pub fn pending_commit(&self, conv_id: &str) -> Result<Option<PendingCommit>> {
        check_conv_id(conv_id)?;
        let slot = self.slot(conv_id)?;
        if slot.group.pending_commit().is_none() {
            return Ok(None);
        }
        Ok(slot.pending.clone())
    }

    /// Merge the staged commit after the server accepted it.
    pub fn merge_pending_commit(&mut self, conv_id: &str) -> Result<()> {
        check_conv_id(conv_id)?;
        let Engine { crypto, groups, .. } = self;
        let slot = slot_mut(groups, conv_id)?;
        if slot.group.pending_commit().is_none() {
            return err(ErrorCode::NoPendingCommit, "there is no staged commit");
        }
        let provider = Provider {
            crypto,
            storage: &slot.storage,
        };
        slot.group
            .merge_pending_commit(&provider)
            .map_err(|e| mls_error("mergePendingCommit failed", e))?;
        slot.pending = None;
        Ok(())
    }

    /// Discard the staged commit after the server rejected it. Idempotent.
    pub fn clear_pending_commit(&mut self, conv_id: &str) -> Result<()> {
        check_conv_id(conv_id)?;
        let slot = slot_mut(&mut self.groups, conv_id)?;
        slot.group
            .clear_pending_commit(&slot.storage)
            .map_err(|e| mls_error("clearPendingCommit failed", e))?;
        slot.pending = None;
        Ok(())
    }

    /// Join a group from a Welcome. **Gate 2** validates every member of the
    /// staged Welcome before the group is created. On any failure nothing is
    /// stored and no KeyPackage is consumed. Returns the `convId`.
    pub fn join_from_welcome(&mut self, welcome: &[u8]) -> Result<String> {
        check_len("Welcome", welcome.len(), MAX_WELCOME_BYTES)?;
        let invalid = |m: &str| CryptoError::new(ErrorCode::InvalidWelcome, m);
        let Engine {
            crypto,
            trust,
            active,
            key_packages,
            groups,
            ..
        } = self;
        let Some(active) = active.as_ref() else {
            return err(ErrorCode::DeviceNotReady, "no active device");
        };

        let message = MlsMessageIn::tls_deserialize_exact(welcome)
            .map_err(|_| invalid("Welcome bytes are malformed"))?;
        let MlsMessageBodyIn::Welcome(welcome) = message.extract() else {
            return err(
                ErrorCode::UnexpectedMessageType,
                "MLS message is not a Welcome",
            );
        };
        if welcome.ciphersuite() != CIPHERSUITE {
            return err(
                ErrorCode::UnsupportedCiphersuite,
                "Welcome uses a ciphersuite that is not allowed",
            );
        }

        // Work on a scratch copy of the KeyPackage store. It is only folded
        // back into the engine after gate 2 passed.
        let base = read_map(key_packages)?;
        let scratch = ScratchStorage(storage_from(base.0.clone()));
        let provider = Provider {
            crypto,
            storage: &scratch.0,
        };
        let processed = ProcessedWelcome::new_from_welcome(&provider, &join_config(), welcome)
            .map_err(|e| {
                use openmls::prelude::WelcomeError;
                let code = match e {
                    WelcomeError::NoMatchingKeyPackage | WelcomeError::PrivateInitKeyNotFound => {
                        ErrorCode::NoMatchingKeyPackage
                    }
                    _ => ErrorCode::InvalidWelcome,
                };
                CryptoError::new(code, format!("Welcome rejected: {e}"))
            })?;

        let group_id = processed.unverified_group_info().group_id().clone();
        let conv_id = core::str::from_utf8(group_id.as_slice())
            .map_err(|_| invalid("group id is not valid UTF-8"))?
            .to_owned();
        check_conv_id(&conv_id)?;
        if groups
            .get(&conv_id)
            .is_some_and(|slot| slot.group.is_active())
        {
            return err(
                ErrorCode::GroupExists,
                "this device is already a member of the group",
            );
        }
        let ratchet_tree = processed
            .unverified_group_info()
            .extensions()
            .ratchet_tree()
            .ok_or_else(|| invalid("Welcome does not carry the ratchet tree extension"))?
            .ratchet_tree()
            .clone();

        // Staging verifies the GroupInfo signature, the tree hash and every
        // leaf signature of the tree shipped in the Welcome.
        let staged = processed
            .into_staged_welcome(&provider, None)
            .map_err(|e| {
                CryptoError::new(ErrorCode::InvalidWelcome, format!("Welcome rejected: {e}"))
            })?;

        // Gate 2: every member, BEFORE `into_group()`. `members()` does not
        // expose leaf extensions, so the leaves are read from the ratchet
        // tree in the Welcome and bound one-to-one to `staged.members()`.
        let tree = ratchet_tree
            .into_verified(CIPHERSUITE, crypto, &group_id)
            .map_err(|_| invalid("ratchet tree in the Welcome is invalid"))?;
        let leaves: Vec<&LeafNode> = tree.leaves().collect();
        let members: Vec<_> = staged.members().collect();
        if leaves.len() != members.len() || leaves.is_empty() {
            return Err(invalid("ratchet tree does not match the group members"));
        }
        let mut device_ids = HashSet::new();
        for (leaf, member) in leaves.iter().zip(members.iter()) {
            if leaf.signature_key().as_slice() != member.signature_key.as_slice()
                || leaf.credential() != &member.credential
            {
                return Err(invalid("ratchet tree does not match the group members"));
            }
            let cert = check_leaf(leaf, trust, Gate::Welcome)?;
            if !device_ids.insert(cert.device_id) {
                return err(
                    ErrorCode::DuplicateMember,
                    "gate 2 (joinFromWelcome): two members share a deviceId",
                );
            }
        }
        let own_is_ours = staged
            .own_leaf_node()
            .is_some_and(|leaf| leaf.signature_key().as_slice() == active.keys.public.as_slice());
        if !own_is_ours {
            return Err(invalid("Welcome is not addressed to this device"));
        }

        let _group = staged.into_group(&provider).map_err(|e| {
            CryptoError::new(ErrorCode::InvalidWelcome, format!("Welcome rejected: {e}"))
        })?;

        // Split the scratch store: entries created by the join become the
        // group's own storage; entries consumed by the join (the one-time
        // KeyPackage and its private keys) are dropped from the KeyPackage
        // store.
        let after = read_map(&scratch.0)?;
        let group_map: HashMap<Vec<u8>, Vec<u8>> = after
            .0
            .iter()
            .filter(|(k, v)| base.0.get(*k) != Some(*v))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let remaining: HashMap<Vec<u8>, Vec<u8>> = base
            .0
            .iter()
            .filter(|(k, _)| after.0.contains_key(*k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let storage = storage_from(group_map);
        // Reload from the split storage: proves the snapshot is self-contained.
        let group = match MlsGroup::load(&storage, &group_id) {
            Ok(Some(group)) => group,
            _ => {
                wipe_storage(&storage);
                return Err(internal("joined group could not be loaded"));
            }
        };

        wipe_storage(key_packages);
        *key_packages = storage_from(remaining);
        groups.insert(
            conv_id.clone(),
            GroupSlot {
                storage,
                group,
                pending: None,
            },
        );
        Ok(conv_id)
    }

    /// Encrypt an application message for the group's current epoch.
    pub fn encrypt(&mut self, conv_id: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        check_conv_id(conv_id)?;
        check_len("plaintext", plaintext.len(), MAX_PLAINTEXT_BYTES)?;
        let Engine {
            crypto,
            active,
            groups,
            ..
        } = self;
        let Some(active) = active.as_ref() else {
            return err(ErrorCode::DeviceNotReady, "no active device");
        };
        let slot = slot_mut(groups, conv_id)?;
        if !slot.group.is_active() {
            return err(
                ErrorCode::GroupInactive,
                "this device is no longer a member of the group",
            );
        }
        let provider = Provider {
            crypto,
            storage: &slot.storage,
        };
        let message = slot
            .group
            .create_message(&provider, &active.signer, plaintext)
            .map_err(|e| mls_error("encrypt failed", e))?;
        message_bytes(&message)
    }

    /// Process an incoming MLS message.
    ///
    /// * Commit: **gate 3** validates every added/updated leaf and the update
    ///   path leaf before `merge_staged_commit()`; a rejected commit is not
    ///   merged.
    /// * Application message: **gate 4** validates the sender leaf against
    ///   the currently pinned master key before the plaintext is returned.
    pub fn process(&mut self, conv_id: &str, message: &[u8]) -> Result<Processed> {
        check_conv_id(conv_id)?;
        check_len("message", message.len(), MAX_MESSAGE_BYTES)?;
        let Engine {
            crypto,
            trust,
            groups,
            ..
        } = self;
        let slot = slot_mut(groups, conv_id)?;
        if !slot.group.is_active() {
            return err(
                ErrorCode::GroupInactive,
                "this device is no longer a member of the group",
            );
        }

        let parsed = MlsMessageIn::tls_deserialize_exact(message).map_err(|_| {
            CryptoError::new(ErrorCode::InvalidMessage, "message bytes are malformed")
        })?;
        let protocol_message: ProtocolMessage = match parsed.extract() {
            MlsMessageBodyIn::PrivateMessage(m) => m.into(),
            MlsMessageBodyIn::PublicMessage(m) => m.into(),
            _ => {
                return err(
                    ErrorCode::UnexpectedMessageType,
                    "MLS message is not a group message",
                )
            }
        };
        if protocol_message.group_id() != slot.group.group_id() {
            return err(
                ErrorCode::WrongConvId,
                "message belongs to a different conversation",
            );
        }

        let provider = Provider {
            crypto,
            storage: &slot.storage,
        };
        let processed = slot
            .group
            .process_message(&provider, protocol_message)
            .map_err(|e| {
                CryptoError::new(
                    ErrorCode::DecryptionFailed,
                    format!("message rejected: {e}"),
                )
            })?;

        let message_epoch = processed.epoch().as_u64();
        let sender = processed.sender().clone();
        let sender_credential = processed.credential().clone();

        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(application) => {
                // Gate 4.
                let Sender::Member(index) = sender else {
                    return err(
                        ErrorCode::InvalidDeviceCert,
                        "gate 4 (application message): sender is not a group member",
                    );
                };
                // The leaf is looked up in the current tree. For a message
                // from a retained past epoch the sender must still occupy the
                // same leaf with the same credential; otherwise its
                // certificate can no longer be verified and it is rejected.
                let leaf = slot
                    .group
                    .public_group()
                    .leaf(index)
                    .filter(|leaf| leaf.credential() == &sender_credential)
                    .ok_or_else(|| {
                        CryptoError::new(
                            ErrorCode::InvalidDeviceCert,
                            "gate 4 (application message): sender is no longer a verifiable member",
                        )
                    })?;
                let cert = check_leaf(leaf, trust, Gate::Application)?;
                Ok(Processed::Application {
                    sender_uid: cert.uid,
                    sender_device_id: cert.device_id,
                    epoch: message_epoch,
                    plaintext: application.into_bytes(),
                })
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                // Gate 3: nothing is merged unless every new leaf passes.
                let duplicate = || {
                    CryptoError::new(
                        ErrorCode::DuplicateMember,
                        "gate 3 (commit): two members would share a deviceId",
                    )
                };
                let mut removed_indices = Vec::new();
                let mut removed_device_ids = Vec::new();
                for remove in staged.remove_proposals() {
                    let index = remove.remove_proposal().removed();
                    removed_indices.push(index);
                    if let Some(leaf) = slot.group.public_group().leaf(index) {
                        removed_device_ids.push(member_cert(leaf)?.device_id);
                    }
                }
                // The committer's own leaf is replaced by the update path.
                let mut replaced = removed_indices.clone();
                if let Sender::Member(index) = sender {
                    replaced.push(index);
                }
                let mut device_ids = member_device_ids(&slot.group, &replaced)?;

                let mut added_device_ids = Vec::new();
                if let Some(path_leaf) = staged.update_path_leaf_node() {
                    let cert = check_leaf(path_leaf, trust, Gate::Commit)?;
                    if !device_ids.insert(cert.device_id.clone()) {
                        return Err(duplicate());
                    }
                    if matches!(sender, Sender::NewMemberCommit) {
                        added_device_ids.push(cert.device_id);
                    }
                } else if let Sender::Member(index) = sender {
                    // No update path: the committer keeps its current leaf.
                    if let Some(leaf) = slot.group.public_group().leaf(index) {
                        device_ids.insert(member_cert(leaf)?.device_id);
                    }
                }
                for update in staged.update_proposals() {
                    check_leaf(update.update_proposal().leaf_node(), trust, Gate::Commit)?;
                }
                for add in staged.add_proposals() {
                    let cert = check_leaf(
                        add.add_proposal().key_package().leaf_node(),
                        trust,
                        Gate::Commit,
                    )?;
                    if !device_ids.insert(cert.device_id.clone()) {
                        return Err(duplicate());
                    }
                    added_device_ids.push(cert.device_id);
                }
                slot.group
                    .merge_staged_commit(&provider, *staged)
                    .map_err(|e| mls_error("commit could not be merged", e))?;
                // Merging a remote commit supersedes any staged local commit.
                slot.pending = None;
                Ok(Processed::Commit {
                    epoch: slot.group.epoch().as_u64(),
                    added_device_ids,
                    removed_device_ids,
                })
            }
            ProcessedMessageContent::ProposalMessage(_)
            | ProcessedMessageContent::ExternalJoinProposalMessage(_) => Ok(Processed::Ignored {
                reason: "standalone proposals are not supported".to_owned(),
            }),
            _ => Ok(Processed::Ignored {
                reason: "message carries no content for this device".to_owned(),
            }),
        }
    }

    /// List the current members of the group.
    pub fn list_members(&self, conv_id: &str) -> Result<Vec<MemberInfo>> {
        check_conv_id(conv_id)?;
        let slot = self.slot(conv_id)?;
        let mut out = Vec::new();
        for member in slot.group.members() {
            let Some(leaf) = slot.group.public_group().leaf(member.index) else {
                continue;
            };
            let cert = member_cert(leaf)?;
            out.push(MemberInfo {
                uid: cert.uid,
                device_id: cert.device_id,
                signature_public_key: member.signature_key,
                leaf_index: member.index.u32(),
            });
        }
        Ok(out)
    }

    /// The group's current epoch.
    pub fn epoch(&self, conv_id: &str) -> Result<u64> {
        check_conv_id(conv_id)?;
        Ok(self.slot(conv_id)?.group.epoch().as_u64())
    }

    /// Serialize the complete state of one group: magic header, version,
    /// the group's whole storage (tree, epoch/ratchet secrets, own HPKE
    /// keys, the staged commit) plus the staged commit/Welcome bytes, and a
    /// SHA-256 trailer. Contains secrets: encrypt before persisting.
    pub fn export_state(&self, conv_id: &str) -> Result<Vec<u8>> {
        check_conv_id(conv_id)?;
        let slot = self.slot(conv_id)?;
        let mut w = Writer::new();
        w.bytes(conv_id.as_bytes())?;
        let storage = Zeroizing::new(read_map_flat(&slot.storage)?);
        w.bytes(storage.as_slice())?;
        match (&slot.pending, slot.group.pending_commit().is_some()) {
            (Some(pending), true) => {
                w.u8(1);
                w.u64(pending.base_epoch);
                w.bytes(&pending.commit)?;
                match &pending.welcome {
                    Some(welcome) => {
                        w.u8(1);
                        w.bytes(welcome)?;
                    }
                    None => w.u8(0),
                }
            }
            (None, false) | (Some(_), false) => w.u8(0),
            (None, true) => return Err(internal("staged commit bytes are missing")),
        }
        let payload = Zeroizing::new(w.finish());
        Ok(seal(GROUP_STATE_MAGIC, STATE_VERSION, payload.as_slice()))
    }

    /// Restore a group exported by [`Engine::export_state`]. Fails closed on a
    /// bad header, version, checksum or any inconsistency. The device
    /// identity must be imported first and must own the group's leaf.
    pub fn import_state(&mut self, state: &[u8]) -> Result<()> {
        let payload = open(
            GROUP_STATE_MAGIC,
            STATE_VERSION,
            state,
            MAX_GROUP_STATE_BYTES,
        )?;
        let corrupt = |m: &str| CryptoError::new(ErrorCode::StateCorrupt, m);
        let Some(active) = self.active.as_ref() else {
            return err(
                ErrorCode::DeviceNotReady,
                "import the device identity before importing group state",
            );
        };
        let mut r = Reader::new(payload);
        let conv_id = r.string()?;
        check_conv_id(&conv_id).map_err(|_| corrupt("stored convId is invalid"))?;
        let mut storage_reader = Reader::new(r.bytes()?);
        let map = storage_reader.map()?;
        storage_reader.finish()?;
        let pending = if r.flag()? {
            let base_epoch = r.u64()?;
            let commit = r.bytes()?.to_vec();
            let welcome = if r.flag()? {
                Some(r.bytes()?.to_vec())
            } else {
                None
            };
            Some(PendingCommit {
                base_epoch,
                commit,
                welcome,
            })
        } else {
            None
        };
        r.finish()?;

        let storage = storage_from(map);
        let group_id = GroupId::from_slice(conv_id.as_bytes());
        let group = MlsGroup::load(&storage, &group_id)
            .map_err(|_| corrupt("stored group state could not be decoded"))?
            .ok_or_else(|| corrupt("stored group state is incomplete"))?;
        if group.ciphersuite() != CIPHERSUITE {
            return Err(corrupt(
                "stored group uses a ciphersuite that is not allowed",
            ));
        }
        if let Some(own_leaf) = group.own_leaf_node() {
            if group.is_active()
                && own_leaf.signature_key().as_slice() != active.keys.public.as_slice()
            {
                return err(
                    ErrorCode::IdentityMismatch,
                    "group state belongs to a different device",
                );
            }
        }
        if group.pending_commit().is_some() != pending.is_some() {
            return Err(corrupt("stored staged commit is inconsistent"));
        }
        self.groups.insert(
            conv_id,
            GroupSlot {
                storage,
                group,
                pending,
            },
        );
        Ok(())
    }

    fn slot(&self, conv_id: &str) -> Result<&GroupSlot> {
        self.groups.get(conv_id).ok_or_else(|| {
            CryptoError::new(
                ErrorCode::GroupNotFound,
                "no group is loaded for this convId",
            )
        })
    }
}

fn slot_mut<'a>(
    groups: &'a mut HashMap<String, GroupSlot>,
    conv_id: &str,
) -> Result<&'a mut GroupSlot> {
    groups.get_mut(conv_id).ok_or_else(|| {
        CryptoError::new(
            ErrorCode::GroupNotFound,
            "no group is loaded for this convId",
        )
    })
}

/// A slot that is active and has no staged commit: required to stage a new one.
fn operational_slot<'a>(
    groups: &'a mut HashMap<String, GroupSlot>,
    conv_id: &str,
) -> Result<&'a mut GroupSlot> {
    let slot = slot_mut(groups, conv_id)?;
    if !slot.group.is_active() {
        return err(
            ErrorCode::GroupInactive,
            "this device is no longer a member of the group",
        );
    }
    if slot.group.pending_commit().is_some() {
        return err(
            ErrorCode::PendingCommitExists,
            "merge or clear the staged commit first",
        );
    }
    Ok(slot)
}

/// The device ids of all current members, skipping the leaves in `except`.
fn member_device_ids(group: &MlsGroup, except: &[LeafNodeIndex]) -> Result<HashSet<String>> {
    let mut ids = HashSet::new();
    for member in group.members() {
        if except.contains(&member.index) {
            continue;
        }
        if let Some(leaf) = group.public_group().leaf(member.index) {
            ids.insert(member_cert(leaf)?.device_id);
        }
    }
    Ok(ids)
}

/// Encode a storage map as one flat byte string.
fn read_map_flat(storage: &MemoryStorage) -> Result<Vec<u8>> {
    let guard = storage
        .values
        .read()
        .map_err(|_| internal("storage lock is poisoned"))?;
    let mut w = Writer::new();
    w.map(&guard)?;
    Ok(w.finish())
}
