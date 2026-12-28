//! Requirement 3: the key-binding attack. A genuine, master-signed
//! certificate is transplanted onto a LeafNode with a different
//! `signature_key`. It must be rejected at all four gates.

mod common;

use chatlyy_crypto_wasm::{
    cert::{validate_leaf, CertFailure, Gate, LeafFields, TrustStore},
    ErrorCode, CERT_SIG_EXT_TYPE,
};
use common::*;
use openmls::prelude::{
    BasicCredential, CredentialWithKey, LeafNodeParameters, NewSignerBundle, SignatureScheme,
};
use openmls_basic_credential::SignatureKeyPair;

#[cfg(target_arch = "wasm32")]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

const CONV: &str = "conv-binding";

struct Scene {
    alice_m: Master,
    bob_m: Master,
    oscar_m: Master,
}

impl Scene {
    fn new() -> Self {
        Self {
            alice_m: Master::new("alice", 1),
            bob_m: Master::new("bob", 2),
            oscar_m: Master::new("oscar", 3),
        }
    }

    fn all(&self) -> [&Master; 3] {
        [&self.alice_m, &self.bob_m, &self.oscar_m]
    }

    /// The attacker: Bob's real certificate and real master signature,
    /// copied from one of Bob's public KeyPackages, on the attacker's own key.
    fn transplant(&self) -> (Raw, LeafView) {
        let mut bob = device(&self.bob_m, "bob-phone", &self.all());
        let stolen = parse_key_package(&one_key_package(&mut bob));
        let attacker = Raw::forged(stolen.identity.clone(), stolen.cert_sig.clone());
        assert_ne!(
            attacker.public_key(),
            stolen.signature_key,
            "attacker holds a different key"
        );
        (attacker, stolen)
    }
}

dual_tests! {
    fn the_stolen_certificate_is_genuine() {
        // Sanity: on Bob's own key the certificate is accepted, so every
        // rejection below is caused by the key binding alone.
        let s = Scene::new();
        let mut alice = device(&s.alice_m, "alice-phone", &s.all());
        let mut bob = device(&s.bob_m, "bob-phone", &s.all());
        alice.create_group(CONV).expect("create");
        alice.add_members(CONV, &[one_key_package(&mut bob)]).expect("genuine leaf accepted");
    }

    fn gate_1_add_members_rejects_a_transplanted_certificate() {
        let s = Scene::new();
        let (attacker, _) = s.transplant();
        let mut alice = device(&s.alice_m, "alice-phone", &s.all());
        alice.create_group(CONV).expect("create");

        let result = alice.add_members(CONV, &[attacker.key_package()]);
        let error = result.expect_err("transplant rejected");
        assert_eq!(error.code, ErrorCode::InvalidDeviceCert);
        assert!(error.message.contains("gate 1"), "{}", error.message);
        assert!(error.message.contains("not the certified device key"), "{}", error.message);
        assert_eq!(alice.has_pending_commit(CONV), Ok(false));
        assert_eq!(alice.list_members(CONV).map(|m| m.len()), Ok(1));
    }

    fn gate_2_join_from_welcome_rejects_a_transplanted_member() {
        let s = Scene::new();
        let (mut attacker, _) = s.transplant();
        let mut alice = device(&s.alice_m, "alice-phone", &s.all());

        // The attacker creates the group posing as Bob and invites Alice.
        attacker.create_group(CONV);
        let (_, welcome) = attacker.add(&[one_key_package(&mut alice)]);
        let error = alice.join_from_welcome(&welcome).expect_err("transplant rejected");
        assert_eq!(error.code, ErrorCode::InvalidDeviceCert);
        assert!(error.message.contains("gate 2"), "{}", error.message);
        assert_eq!(code(alice.list_members(CONV)), ErrorCode::GroupNotFound);
        assert_eq!(code(alice.encrypt(CONV, b"x")), ErrorCode::GroupNotFound);
    }

    fn gate_2_checks_every_member_not_just_the_inviter() {
        let s = Scene::new();
        let (attacker, _) = s.transplant();
        let mut alice = device(&s.alice_m, "alice-phone", &s.all());

        // An otherwise honest inviter (raw OpenMLS, no gates) lets the
        // transplanted leaf into the group and then invites Alice.
        let mut oscar = Raw::certified(&s.oscar_m, "oscar-phone");
        oscar.create_group(CONV);
        oscar.add(&[attacker.key_package()]);
        let (_, welcome) = oscar.add(&[one_key_package(&mut alice)]);
        let error = alice.join_from_welcome(&welcome).expect_err("transplant rejected");
        assert_eq!(error.code, ErrorCode::InvalidDeviceCert);
        assert!(error.message.contains("gate 2"), "{}", error.message);
        assert_eq!(code(alice.list_members(CONV)), ErrorCode::GroupNotFound);
    }

    fn gate_3_commit_rejects_an_added_transplanted_leaf() {
        let s = Scene::new();
        let (attacker, _) = s.transplant();
        let mut alice = device(&s.alice_m, "alice-phone", &s.all());
        let mut oscar = Raw::certified(&s.oscar_m, "oscar-phone");
        alice.create_group(CONV).expect("create");
        let out = alice.add_members(CONV, &[oscar.key_package()]).expect("add");
        alice.merge_pending_commit(CONV).expect("merge");
        oscar.join(&out.welcome);
        let before = alice.list_members(CONV).expect("members");

        let (commit, _) = oscar.add(&[attacker.key_package()]);
        let error = alice.process(CONV, &commit).expect_err("transplant rejected");
        assert_eq!(error.code, ErrorCode::InvalidDeviceCert);
        assert!(error.message.contains("gate 3"), "{}", error.message);
        assert_eq!(alice.epoch(CONV), Ok(1), "commit was not merged");
        assert_eq!(alice.list_members(CONV).expect("members"), before);
    }

    fn gate_3_commit_rejects_an_update_path_leaf_with_a_swapped_key() {
        let s = Scene::new();
        let mut alice = device(&s.alice_m, "alice-phone", &s.all());
        let mut oscar = Raw::certified(&s.oscar_m, "oscar-phone");
        alice.create_group(CONV).expect("create");
        let out = alice.add_members(CONV, &[oscar.key_package()]).expect("add");
        alice.merge_pending_commit(CONV).expect("merge");
        oscar.join(&out.welcome);
        let before = alice.list_members(CONV).expect("members");

        // Oscar rotates his leaf to a brand new signature key but keeps his
        // (genuine) certificate and master signature, which name the OLD key.
        let new_signer = SignatureKeyPair::new(SignatureScheme::ED25519).expect("keygen");
        let bundle = NewSignerBundle {
            signer: &new_signer,
            credential_with_key: CredentialWithKey {
                credential: BasicCredential::new(oscar.identity.clone()).into(),
                signature_key: new_signer.public().to_vec().into(),
            },
        };
        let group = oscar.group.as_mut().expect("group");
        let commit = group
            .self_update_with_new_signer(
                &oscar.provider,
                &oscar.signer,
                bundle,
                LeafNodeParameters::builder()
                    .with_extensions(oscar.leaf_extensions.clone())
                    .build(),
            )
            .expect("raw key rotation")
            .commit()
            .to_bytes()
            .expect("serialize");

        let error = alice.process(CONV, &commit).expect_err("swapped key rejected");
        assert_eq!(error.code, ErrorCode::InvalidDeviceCert);
        assert!(error.message.contains("gate 3"), "{}", error.message);
        assert!(error.message.contains("not the certified device key"), "{}", error.message);
        assert_eq!(alice.epoch(CONV), Ok(1), "commit was not merged");
        assert_eq!(alice.list_members(CONV).expect("members"), before);
    }

    fn gate_4_application_rejects_a_transplanted_sender_leaf() {
        // Gates 1-3 make it impossible for a transplanted leaf to enter an
        // engine-held group, so the gate-4 rule is exercised on the exact
        // validation the engine runs for an application sender.
        let s = Scene::new();
        let (attacker, stolen) = s.transplant();
        let mut trusted = TrustStore::default();
        trusted
            .replace(&s.all().map(|m| m.entry()))
            .expect("trust");
        let payload = stolen.cert_sig.clone().expect("stolen signature");
        let attacker_key = attacker.public_key();

        let transplanted = LeafFields {
            basic_identity: Some(stolen.identity.as_slice()),
            signature_key: attacker_key.as_slice(),
            unknown_extensions: vec![(CERT_SIG_EXT_TYPE, payload.as_slice())],
            declares_cert_sig_capability: true,
        };
        let failure = validate_leaf(&transplanted, &trusted).expect_err("transplant rejected");
        assert_eq!(failure, CertFailure::KeyBinding);
        let error = failure.into_error(Gate::Application);
        assert_eq!(error.code, ErrorCode::InvalidDeviceCert);
        assert!(error.message.contains("gate 4"), "{}", error.message);

        // Control: the same certificate on Bob's real key passes.
        let genuine = LeafFields {
            signature_key: stolen.signature_key.as_slice(),
            ..transplanted.clone()
        };
        assert_eq!(validate_leaf(&genuine, &trusted).map(|c| c.device_id).as_deref(), Ok("bob-phone"));
    }

    fn gate_4_application_checks_the_sender_against_the_pinned_master_key() {
        let s = Scene::new();
        let mut alice = device(&s.alice_m, "alice-phone", &s.all());
        let mut bob = device(&s.bob_m, "bob-phone", &s.all());
        alice.create_group(CONV).expect("create");
        add_and_join(&mut alice, &mut bob, CONV);

        let first = bob.encrypt(CONV, b"one").expect("encrypt");
        let (uid, _, _, pt) = expect_application(alice.process(CONV, &first).expect("process"));
        assert_eq!((uid.as_str(), pt.as_slice()), ("bob", b"one".as_slice()));

        // Bob's master key was rotated: Alice now pins a different key for
        // "bob". Bob's old device certificate no longer verifies.
        let rotated = Master::new("bob", 42);
        trust(&mut alice, &[&s.alice_m, &rotated]);
        let second = bob.encrypt(CONV, b"two").expect("encrypt");
        let error = alice.process(CONV, &second).expect_err("rotated key");
        assert_eq!(error.code, ErrorCode::MasterKeyMismatch);
        assert!(error.message.contains("gate 4"), "{}", error.message);

        // Bob's uid is no longer trusted at all: a ghost device.
        trust(&mut alice, &[&s.alice_m]);
        let third = bob.encrypt(CONV, b"three").expect("encrypt");
        let error = alice.process(CONV, &third).expect_err("unpinned uid");
        assert_eq!(error.code, ErrorCode::InvalidDeviceCert);
        assert!(error.message.contains("gate 4"), "{}", error.message);

        // With the original key pinned again, traffic resumes.
        trust(&mut alice, &s.all());
        let fourth = bob.encrypt(CONV, b"four").expect("encrypt");
        let (_, dev, _, pt) = expect_application(alice.process(CONV, &fourth).expect("process"));
        assert_eq!((dev.as_str(), pt.as_slice()), ("bob-phone", b"four".as_slice()));
    }
}
