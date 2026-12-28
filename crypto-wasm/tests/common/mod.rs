//! Shared test helpers.
//!
//! * [`Master`]: a user's Ed25519 master key (the "primary device").
//! * [`device`]: an honest, fully provisioned [`Engine`].
//! * [`Raw`]: a client driven directly through OpenMLS, bypassing the engine.
//!   It plays both the attacker (forged leaves) and an independent observer
//!   that inspects what really travels on the wire.

#![allow(dead_code)]

use chatlyy_crypto_wasm::{
    cert::{cert_sig_extension_payload, signing_payload, DeviceCert},
    CryptoError, Engine, ErrorCode, Processed, CERT_SIG_EXT_TYPE, CIPHERSUITE,
};
use ed25519_dalek::{Signer as _, SigningKey};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;

/// Declares tests that run natively (`cargo test`) and in a real browser
/// (`wasm-pack test --headless --chrome`).
#[macro_export]
macro_rules! dual_tests {
    ($( $(#[$meta:meta])* fn $name:ident() $body:block )*) => {
        $(
            $(#[$meta])*
            #[cfg_attr(not(target_arch = "wasm32"), test)]
            #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
            fn $name() $body
        )*
    };
}

pub const NOW: &str = "2026-12-28T14:25:00.000Z";

/// A user's master signing key. Lives outside the engine, like the primary
/// device's key does in production.
pub struct Master {
    pub uid: String,
    key: SigningKey,
}

impl Master {
    /// Deterministic test master key for `uid`.
    pub fn new(uid: &str, seed: u8) -> Self {
        Self {
            uid: uid.to_owned(),
            key: SigningKey::from_bytes(&[seed; 32]),
        }
    }

    pub fn public_hex(&self) -> String {
        chatlyy_crypto_wasm::cert::hex_encode(&self.key.verifying_key().to_bytes())
    }

    pub fn entry(&self) -> (String, String) {
        (self.uid.clone(), self.public_hex())
    }

    /// Raw 64-byte Ed25519 signature.
    pub fn sign(&self, payload: &[u8]) -> [u8; 64] {
        self.key.sign(payload).to_bytes()
    }
}

pub fn trust(engine: &mut Engine, masters: &[&Master]) {
    let entries: Vec<(String, String)> = masters.iter().map(|m| m.entry()).collect();
    engine
        .set_trusted_master_keys(&entries)
        .expect("trusted keys accepted");
}

/// An honest device: provisioned through prepare -> master signs -> finalize.
pub fn device(master: &Master, device_id: &str, trusted: &[&Master]) -> Engine {
    let mut engine = Engine::new();
    trust(&mut engine, trusted);
    let prepared = engine
        .prepare_device(&master.uid, device_id, NOW)
        .expect("prepareDevice");
    let signature = master.sign(&prepared.signing_payload);
    engine.finalize_device(&signature).expect("finalizeDevice");
    engine
}

/// The error code of a result that must have failed.
#[track_caller]
pub fn code<T: core::fmt::Debug>(result: Result<T, CryptoError>) -> ErrorCode {
    match result {
        Ok(value) => panic!("expected an error, got Ok({value:?})"),
        Err(e) => {
            assert!(!e.message.is_empty(), "error message must not be empty");
            e.code
        }
    }
}

pub fn one_key_package(engine: &mut Engine) -> Vec<u8> {
    engine
        .generate_key_packages(1)
        .expect("generateKeyPackages")
        .remove(0)
}

/// `inviter` adds `joiner`; the commit is merged and the joiner joins.
/// Returns the commit bytes so other members can process them.
pub fn add_and_join(inviter: &mut Engine, joiner: &mut Engine, conv: &str) -> Vec<u8> {
    let kp = one_key_package(joiner);
    let out = inviter.add_members(conv, &[kp]).expect("addMembers");
    inviter.merge_pending_commit(conv).expect("merge");
    assert_eq!(joiner.join_from_welcome(&out.welcome).expect("join"), conv);
    out.commit
}

pub fn expect_application(processed: Processed) -> (String, String, u64, Vec<u8>) {
    match processed {
        Processed::Application {
            sender_uid,
            sender_device_id,
            epoch,
            plaintext,
        } => (sender_uid, sender_device_id, epoch, plaintext),
        other => panic!("expected an application message, got {other:?}"),
    }
}

pub fn expect_commit(processed: Processed) -> (u64, Vec<String>, Vec<String>) {
    match processed {
        Processed::Commit {
            epoch,
            added_device_ids,
            removed_device_ids,
        } => (epoch, added_device_ids, removed_device_ids),
        other => panic!("expected a commit, got {other:?}"),
    }
}

/// What a serialized KeyPackage really carries in its signed leaf.
pub struct LeafView {
    pub identity: Vec<u8>,
    pub signature_key: Vec<u8>,
    /// Payload of the `0xF001` extension, if present.
    pub cert_sig: Option<Vec<u8>>,
    pub declares_capability: bool,
    pub encryption_key: Vec<u8>,
    /// Only set when the view comes from a KeyPackage.
    pub init_key: Vec<u8>,
    pub last_resort: bool,
}

pub fn view_leaf(leaf: &LeafNode) -> LeafView {
    let identity = BasicCredential::try_from(leaf.credential().clone())
        .expect("basic credential")
        .identity()
        .to_vec();
    LeafView {
        identity,
        signature_key: leaf.signature_key().as_slice().to_vec(),
        cert_sig: leaf
            .extensions()
            .unknown(CERT_SIG_EXT_TYPE)
            .map(|e| e.0.clone()),
        declares_capability: leaf
            .capabilities()
            .extensions()
            .contains(&ExtensionType::Unknown(CERT_SIG_EXT_TYPE)),
        encryption_key: leaf
            .encryption_key()
            .tls_serialize_detached()
            .expect("serialize"),
        init_key: Vec::new(),
        last_resort: false,
    }
}

pub fn parse_key_package(bytes: &[u8]) -> LeafView {
    let crypto = OpenMlsRustCrypto::default();
    let message = MlsMessageIn::tls_deserialize_exact(bytes).expect("KeyPackage parses");
    let MlsMessageBodyIn::KeyPackage(kp) = message.extract() else {
        panic!("not a KeyPackage");
    };
    let kp = kp
        .validate(crypto.crypto(), ProtocolVersion::Mls10)
        .expect("KeyPackage validates");
    assert_eq!(kp.ciphersuite(), CIPHERSUITE);
    let mut view = view_leaf(kp.leaf_node());
    view.last_resort = kp.last_resort();
    view.init_key = kp.hpke_init_key().as_slice().to_vec();
    view
}

fn raw_capabilities() -> Capabilities {
    Capabilities::builder()
        .ciphersuites(vec![CIPHERSUITE])
        .extensions(vec![
            ExtensionType::Unknown(CERT_SIG_EXT_TYPE),
            ExtensionType::LastResort,
        ])
        .credentials(vec![CredentialType::Basic])
        .build()
}

fn raw_join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .padding_size(128)
        .set_past_epoch_deletion_policy(PastEpochDeletionPolicy::MaxEpochs(5))
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(10, 1000))
        .use_ratchet_tree_extension(true)
        .build()
}

pub fn cert_sig_extension(payload: Vec<u8>) -> Extensions<LeafNode> {
    Extensions::single(Extension::Unknown(
        CERT_SIG_EXT_TYPE,
        UnknownExtension(payload),
    ))
    .expect("leaf extension")
}

/// A client that talks MLS directly through OpenMLS.
pub struct Raw {
    pub provider: OpenMlsRustCrypto,
    pub signer: SignatureKeyPair,
    pub identity: Vec<u8>,
    pub leaf_extensions: Extensions<LeafNode>,
    pub group: Option<MlsGroup>,
}

impl Raw {
    /// A fresh key pair with an arbitrary credential and leaf extensions.
    pub fn forged(identity: Vec<u8>, cert_sig_payload: Option<Vec<u8>>) -> Self {
        let signer = SignatureKeyPair::new(SignatureScheme::ED25519).expect("keygen");
        Self {
            provider: OpenMlsRustCrypto::default(),
            signer,
            identity,
            leaf_extensions: match cert_sig_payload {
                Some(payload) => cert_sig_extension(payload),
                None => Extensions::empty(),
            },
            group: None,
        }
    }

    /// A correctly certified device of `master`, but driven through raw
    /// OpenMLS instead of the engine.
    pub fn certified(master: &Master, device_id: &str) -> Self {
        let signer = SignatureKeyPair::new(SignatureScheme::ED25519).expect("keygen");
        let public: [u8; 32] = signer.public().try_into().expect("32-byte key");
        let cert = DeviceCert::new(&master.uid, device_id, &public, NOW).expect("cert");
        let json = cert.canonical_json();
        let signature = master.sign(&signing_payload(&json));
        Self {
            provider: OpenMlsRustCrypto::default(),
            signer,
            identity: json.into_bytes(),
            leaf_extensions: cert_sig_extension(cert_sig_extension_payload(&signature).to_vec()),
            group: None,
        }
    }

    /// A fresh key pair whose credential bytes are produced by `make` from
    /// the key's hex encoding, with a genuine master signature over exactly
    /// those bytes. Used to probe the canonical-JSON rule in isolation.
    pub fn signed_identity(master: &Master, make: impl Fn(&str) -> String) -> Self {
        let signer = SignatureKeyPair::new(SignatureScheme::ED25519).expect("keygen");
        let identity = make(&chatlyy_crypto_wasm::cert::hex_encode(signer.public()));
        let signature = master.sign(&signing_payload(&identity));
        Self {
            provider: OpenMlsRustCrypto::default(),
            signer,
            identity: identity.into_bytes(),
            leaf_extensions: cert_sig_extension(cert_sig_extension_payload(&signature).to_vec()),
            group: None,
        }
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.signer.public().to_vec()
    }

    fn credential_with_key(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(self.identity.clone()).into(),
            signature_key: self.signer.public().to_vec().into(),
        }
    }

    pub fn key_package(&self) -> Vec<u8> {
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(raw_capabilities())
            .leaf_node_extensions(self.leaf_extensions.clone())
            .build(
                CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.credential_with_key(),
            )
            .expect("raw KeyPackage");
        MlsMessageOut::from(bundle.key_package().clone())
            .to_bytes()
            .expect("serialize")
    }

    pub fn create_group(&mut self, conv: &str) {
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .padding_size(128)
            .set_past_epoch_deletion_policy(PastEpochDeletionPolicy::MaxEpochs(5))
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(10, 1000))
            .use_ratchet_tree_extension(true)
            .capabilities(raw_capabilities())
            .with_leaf_node_extensions(self.leaf_extensions.clone())
            .expect("leaf extensions")
            .build();
        self.group = Some(
            MlsGroup::new_with_group_id(
                &self.provider,
                &self.signer,
                &config,
                GroupId::from_slice(conv.as_bytes()),
                self.credential_with_key(),
            )
            .expect("raw group"),
        );
    }

    fn group_mut(&mut self) -> &mut MlsGroup {
        self.group.as_mut().expect("raw client has a group")
    }

    pub fn group(&self) -> &MlsGroup {
        self.group.as_ref().expect("raw client has a group")
    }

    fn parse_key_packages(&self, key_packages: &[Vec<u8>]) -> Vec<KeyPackage> {
        key_packages
            .iter()
            .map(|bytes| {
                let message =
                    MlsMessageIn::tls_deserialize_exact(bytes.as_slice()).expect("parses");
                let MlsMessageBodyIn::KeyPackage(kp) = message.extract() else {
                    panic!("not a KeyPackage");
                };
                kp.validate(self.provider.crypto(), ProtocolVersion::Mls10)
                    .expect("validates")
            })
            .collect()
    }

    /// Commit an Add (and merge it locally). Returns `(commit, welcome)`.
    pub fn add(&mut self, key_packages: &[Vec<u8>]) -> (Vec<u8>, Vec<u8>) {
        let kps = self.parse_key_packages(key_packages);
        let provider = &self.provider;
        let signer = &self.signer;
        let group = self.group.as_mut().expect("raw client has a group");
        let (commit, welcome, _) = group.add_members(provider, signer, &kps).expect("raw add");
        group.merge_pending_commit(provider).expect("raw merge");
        (
            commit.to_bytes().expect("serialize"),
            welcome.to_bytes().expect("serialize"),
        )
    }

    /// Commit a self-update with the given leaf parameters (and merge it).
    pub fn self_update(&mut self, parameters: LeafNodeParameters) -> Vec<u8> {
        let provider = &self.provider;
        let signer = &self.signer;
        let group = self.group.as_mut().expect("raw client has a group");
        let bundle = group
            .self_update(provider, signer, parameters)
            .expect("raw self update");
        group.merge_pending_commit(provider).expect("raw merge");
        bundle.commit().to_bytes().expect("serialize")
    }

    pub fn join(&mut self, welcome: &[u8]) {
        let message = MlsMessageIn::tls_deserialize_exact(welcome).expect("welcome parses");
        let MlsMessageBodyIn::Welcome(welcome) = message.extract() else {
            panic!("not a Welcome");
        };
        let staged =
            StagedWelcome::new_from_welcome(&self.provider, &raw_join_config(), welcome, None)
                .expect("raw staged welcome");
        self.group = Some(staged.into_group(&self.provider).expect("raw join"));
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let provider = &self.provider;
        let signer = &self.signer;
        let group = self.group.as_mut().expect("raw client has a group");
        group
            .create_message(provider, signer, plaintext)
            .expect("raw encrypt")
            .to_bytes()
            .expect("serialize")
    }

    /// Process a message; commits are merged. Returns application plaintext.
    pub fn process(&mut self, bytes: &[u8]) -> Option<Vec<u8>> {
        let message = MlsMessageIn::tls_deserialize_exact(bytes).expect("message parses");
        let protocol = message
            .try_into_protocol_message()
            .expect("protocol message");
        let provider = &self.provider;
        let group = self.group.as_mut().expect("raw client has a group");
        let processed = group
            .process_message(provider, protocol)
            .expect("raw process");
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(m) => Some(m.into_bytes()),
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                group
                    .merge_staged_commit(provider, *staged)
                    .expect("raw merge staged");
                None
            }
            _ => None,
        }
    }

    /// Every member's leaf as it really is in this client's ratchet tree.
    pub fn member_leaves(&self) -> Vec<LeafView> {
        let group = self.group();
        group
            .members()
            .map(|m| view_leaf(group.public_group().leaf(m.index).expect("leaf")))
            .collect()
    }
}
