//! Requirement 2: the `0xF001` master-signature extension travels inside the
//! signed LeafNode through KeyPackage, Welcome, Add/Update Commit and
//! `listMembers`; missing / duplicate / wrong-version / wrong-length
//! extensions are rejected.

mod common;

use chatlyy_crypto_wasm::{
    cert::{
        hex_decode_key, signing_payload, validate_leaf, CertFailure, DeviceCert, Gate, LeafFields,
        TrustStore,
    },
    ErrorCode, CERT_SIG_EXT_LEN, CERT_SIG_EXT_TYPE, CERT_SIG_EXT_VERSION,
};
use common::*;
use ed25519_dalek::{Signature, VerifyingKey};
use openmls::prelude::{Extension, Extensions, LeafNode, LeafNodeParameters, UnknownExtension};

#[cfg(target_arch = "wasm32")]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

const CONV: &str = "conv-ext";

/// Independently verify (with ed25519-dalek, not the engine) that a leaf
/// carries `0x01 || masterSignature` over its own certificate.
fn assert_leaf_is_certified(leaf: &LeafView, master: &Master) {
    let payload = leaf.cert_sig.as_ref().expect("0xF001 extension present");
    assert_eq!(payload.len(), CERT_SIG_EXT_LEN, "exactly 65 bytes");
    assert_eq!(payload[0], CERT_SIG_EXT_VERSION, "version byte 0x01");
    assert!(leaf.declares_capability, "0xF001 declared in capabilities");

    let json = String::from_utf8(leaf.identity.clone()).expect("utf8 credential");
    let cert = DeviceCert::parse_canonical(json.as_bytes()).expect("canonical cert");
    assert_eq!(cert.uid, master.uid);
    assert_eq!(
        hex_decode_key(&cert.device_public_key_hex)
            .expect("hex")
            .as_slice(),
        leaf.signature_key.as_slice(),
        "certificate names the leaf signature key"
    );
    let key = VerifyingKey::from_bytes(&hex_decode_key(&master.public_hex()).expect("hex"))
        .expect("master key");
    let signature = Signature::from_bytes(payload[1..].try_into().expect("64 bytes"));
    key.verify_strict(&signing_payload(&json), &signature)
        .expect("master signature verifies");
}

struct World {
    alice_m: Master,
    bob_m: Master,
    oscar_m: Master,
}

impl World {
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

    fn master_of(&self, uid: &str) -> &Master {
        self.all()
            .into_iter()
            .find(|m| m.uid == uid)
            .expect("known uid")
    }

    fn assert_all_certified(&self, leaves: &[LeafView]) {
        for leaf in leaves {
            let json = String::from_utf8(leaf.identity.clone()).expect("utf8");
            let cert = DeviceCert::parse_canonical(json.as_bytes()).expect("cert");
            assert_leaf_is_certified(leaf, self.master_of(&cert.uid));
        }
    }
}

/// A raw client that is correctly certified except for its extension payload.
fn with_extension(
    master: &Master,
    device_id: &str,
    mutate: impl Fn(Vec<u8>) -> Option<Vec<u8>>,
) -> Raw {
    let mut raw = Raw::certified(master, device_id);
    let good = raw
        .leaf_extensions
        .unknown(CERT_SIG_EXT_TYPE)
        .expect("certified raw client has the extension")
        .0
        .clone();
    raw.leaf_extensions = match mutate(good) {
        Some(payload) => cert_sig_extension(payload),
        None => Extensions::empty(),
    };
    raw
}

type Mutation = (&'static str, fn(Vec<u8>) -> Option<Vec<u8>>);

fn bad_extensions() -> Vec<Mutation> {
    vec![
        ("missing", |_| None),
        ("wrong version 0x00", |mut p| {
            p[0] = 0x00;
            Some(p)
        }),
        ("wrong version 0x02", |mut p| {
            p[0] = 0x02;
            Some(p)
        }),
        ("64 bytes (bare signature, no version)", |p| {
            Some(p[1..].to_vec())
        }),
        ("64 bytes (truncated)", |mut p| {
            p.pop();
            Some(p)
        }),
        ("66 bytes", |mut p| {
            p.push(0);
            Some(p)
        }),
        ("empty", |_| Some(Vec::new())),
        ("signature bit flipped", |mut p| {
            p[40] ^= 0x01;
            Some(p)
        }),
    ]
}

dual_tests! {
    fn key_packages_carry_the_extension_inside_the_signed_leaf() {
        let w = World::new();
        let mut alice = device(&w.alice_m, "alice-phone", &w.all());
        let key_packages = alice.generate_key_packages(3).expect("key packages");
        for kp in &key_packages {
            assert_leaf_is_certified(&parse_key_package(kp), &w.alice_m);
        }
        let flags: Vec<bool> = key_packages.iter().map(|kp| parse_key_package(kp).last_resort).collect();
        assert_eq!(flags, vec![false, false, true], "only the final KeyPackage is last-resort");

        // The extension sits inside the signed leaf: changing a single byte
        // of it breaks the KeyPackage signature, so nobody can swap it.
        let payload = parse_key_package(&key_packages[0]).cert_sig.expect("payload");
        let position = key_packages[0]
            .windows(payload.len())
            .position(|w| w == payload.as_slice())
            .expect("extension bytes are in the KeyPackage");
        let mut tampered = key_packages[0].clone();
        tampered[position + 5] ^= 0x01;
        let mut inviter = device(&w.bob_m, "bob-phone", &w.all());
        inviter.create_group(CONV).expect("create");
        assert_eq!(code(inviter.add_members(CONV, &[tampered])), ErrorCode::InvalidKeyPackage);
    }

    fn extension_propagates_through_welcome_add_and_update_commits() {
        let w = World::new();
        let mut alice = device(&w.alice_m, "alice-phone", &w.all());
        let mut bob = device(&w.bob_m, "bob-phone", &w.all());
        // Oscar is a correctly certified member who runs raw OpenMLS, so the
        // test can look at the ratchet tree that really arrived over the wire.
        let mut oscar = Raw::certified(&w.oscar_m, "oscar-observer");

        // Creator leaf + Welcome.
        alice.create_group(CONV).expect("create");
        let out = alice.add_members(CONV, &[oscar.key_package()]).expect("add oscar");
        alice.merge_pending_commit(CONV).expect("merge");
        oscar.join(&out.welcome);
        let leaves = oscar.member_leaves();
        assert_eq!(leaves.len(), 2);
        w.assert_all_certified(&leaves);

        // Add commit: Oscar learns Bob's leaf from Alice's commit.
        let out = alice.add_members(CONV, &[one_key_package(&mut bob)]).expect("add bob");
        alice.merge_pending_commit(CONV).expect("merge");
        oscar.process(&out.commit);
        assert_eq!(bob.join_from_welcome(&out.welcome).as_deref(), Ok(CONV));
        let leaves = oscar.member_leaves();
        assert_eq!(leaves.len(), 3);
        w.assert_all_certified(&leaves);

        // Update commit: Bob rotates his leaf; the new leaf is still certified.
        let bob_before = leaves
            .iter()
            .find(|l| String::from_utf8_lossy(&l.identity).contains("bob-phone"))
            .expect("bob leaf")
            .encryption_key
            .clone();
        let commit = bob.self_update(CONV).expect("selfUpdate");
        bob.merge_pending_commit(CONV).expect("merge");
        oscar.process(&commit);
        let (epoch, added, removed) = expect_commit(alice.process(CONV, &commit).expect("gate 3 accepts"));
        assert_eq!((epoch, added.len(), removed.len()), (3, 0, 0));
        let leaves = oscar.member_leaves();
        w.assert_all_certified(&leaves);
        let bob_after = &leaves
            .iter()
            .find(|l| String::from_utf8_lossy(&l.identity).contains("bob-phone"))
            .expect("bob leaf")
            .encryption_key;
        assert_ne!(&bob_before, bob_after, "the update really replaced the leaf");

        // The committer's own path leaf (Alice's, from the Add commits) kept
        // the extension as well, and listMembers agrees everywhere.
        let expected: Vec<(String, String)> = vec![
            ("alice".into(), "alice-phone".into()),
            ("oscar".into(), "oscar-observer".into()),
            ("bob".into(), "bob-phone".into()),
        ];
        for engine in [&alice, &bob] {
            let members: Vec<(String, String)> = engine
                .list_members(CONV)
                .expect("listMembers")
                .into_iter()
                .map(|m| (m.uid, m.device_id))
                .collect();
            assert_eq!(members, expected);
        }
        let keys: Vec<Vec<u8>> = alice
            .list_members(CONV)
            .expect("listMembers")
            .into_iter()
            .map(|m| m.signature_public_key)
            .collect();
        let tree_keys: Vec<Vec<u8>> = leaves.iter().map(|l| l.signature_key.clone()).collect();
        assert_eq!(keys, tree_keys);

        // And traffic flows between engine and raw members.
        let ct = oscar.encrypt(b"observer speaking");
        let (uid, dev, _, pt) = expect_application(bob.process(CONV, &ct).expect("process"));
        assert_eq!((uid.as_str(), dev.as_str(), pt.as_slice()), ("oscar", "oscar-observer", b"observer speaking".as_slice()));
    }

    fn gate_1_rejects_missing_wrong_version_and_wrong_length_extensions() {
        let w = World::new();
        let mut alice = device(&w.alice_m, "alice-phone", &w.all());
        alice.create_group(CONV).expect("create");
        for (name, mutate) in bad_extensions() {
            let forged = with_extension(&w.bob_m, "bob-phone", mutate);
            assert_eq!(
                code(alice.add_members(CONV, &[forged.key_package()])),
                ErrorCode::InvalidDeviceCert,
                "{name}"
            );
            assert_eq!(alice.has_pending_commit(CONV), Ok(false), "{name}: nothing staged");
            assert_eq!(alice.epoch(CONV), Ok(0), "{name}");
        }
        // One bad KeyPackage poisons the whole batch.
        let good = Raw::certified(&w.bob_m, "bob-phone");
        let bad = with_extension(&w.oscar_m, "oscar-phone", |_| None);
        assert_eq!(
            code(alice.add_members(CONV, &[good.key_package(), bad.key_package()])),
            ErrorCode::InvalidDeviceCert
        );
        assert_eq!(alice.list_members(CONV).map(|m| m.len()), Ok(1));
        // Control: the untouched certified client is accepted.
        alice.add_members(CONV, &[good.key_package()]).expect("control");
    }

    fn gate_2_rejects_a_welcome_containing_a_badly_certified_member() {
        let w = World::new();
        for (name, mutate) in bad_extensions() {
            let mut alice = device(&w.alice_m, "alice-phone", &w.all());
            let kp = one_key_package(&mut alice);

            let mut creator = with_extension(&w.bob_m, "bob-phone", mutate);
            creator.create_group(CONV);
            let (_, welcome) = creator.add(std::slice::from_ref(&kp));
            assert_eq!(code(alice.join_from_welcome(&welcome)), ErrorCode::InvalidDeviceCert, "{name}");
            assert_eq!(code(alice.list_members(CONV)), ErrorCode::GroupNotFound, "{name}: not joined");

            // The rejected Welcome did not burn the KeyPackage.
            let mut honest = Raw::certified(&w.bob_m, "bob-phone");
            honest.create_group(CONV);
            let (_, welcome) = honest.add(&[kp]);
            assert_eq!(alice.join_from_welcome(&welcome).as_deref(), Ok(CONV), "{name}: control");
        }
    }

    fn gate_3_rejects_commits_that_add_or_update_to_a_badly_certified_leaf() {
        let w = World::new();
        for (name, mutate) in bad_extensions() {
            let mut alice = device(&w.alice_m, "alice-phone", &w.all());
            // Oscar is a legitimate member who turns malicious.
            let mut oscar = Raw::certified(&w.oscar_m, "oscar-phone");
            alice.create_group(CONV).expect("create");
            let out = alice.add_members(CONV, &[oscar.key_package()]).expect("add");
            alice.merge_pending_commit(CONV).expect("merge");
            oscar.join(&out.welcome);
            let members_before = alice.list_members(CONV).expect("members");

            // (a) Add proposal carrying a bad leaf.
            let forged = with_extension(&w.bob_m, "bob-phone", mutate);
            let (commit, _) = oscar.add(&[forged.key_package()]);
            assert_eq!(code(alice.process(CONV, &commit)), ErrorCode::InvalidDeviceCert, "{name}: add");
            assert_eq!(alice.epoch(CONV), Ok(1), "{name}: commit was not merged");
            assert_eq!(alice.list_members(CONV).expect("members"), members_before, "{name}");
        }

        for (name, mutate) in bad_extensions() {
            let mut alice = device(&w.alice_m, "alice-phone", &w.all());
            let mut oscar = Raw::certified(&w.oscar_m, "oscar-phone");
            alice.create_group(CONV).expect("create");
            let out = alice.add_members(CONV, &[oscar.key_package()]).expect("add");
            alice.merge_pending_commit(CONV).expect("merge");
            oscar.join(&out.welcome);

            // (b) Update path: Oscar replaces the extension on his own leaf.
            let good = oscar.leaf_extensions.unknown(CERT_SIG_EXT_TYPE).expect("ext").0.clone();
            let extensions: Extensions<LeafNode> = match mutate(good) {
                Some(payload) => cert_sig_extension(payload),
                None => Extensions::empty(),
            };
            let commit = oscar.self_update(LeafNodeParameters::builder().with_extensions(extensions).build());
            assert_eq!(code(alice.process(CONV, &commit)), ErrorCode::InvalidDeviceCert, "{name}: update");
            assert_eq!(alice.epoch(CONV), Ok(1), "{name}: commit was not merged");
        }
    }

    fn openmls_refuses_duplicate_extensions_and_so_does_the_validator() {
        let alice = Master::new("alice", 1);
        let raw = Raw::certified(&alice, "alice-phone");
        let payload = raw.leaf_extensions.unknown(CERT_SIG_EXT_TYPE).expect("ext").0.clone();

        // Layer 1: an RFC 9420 extension list cannot contain the same type
        // twice; OpenMLS refuses to build (and to deserialize) such a leaf.
        let twice = vec![
            Extension::Unknown(CERT_SIG_EXT_TYPE, UnknownExtension(payload.clone())),
            Extension::Unknown(CERT_SIG_EXT_TYPE, UnknownExtension(payload.clone())),
        ];
        assert!(Extensions::<LeafNode>::from_vec(twice).is_err());

        // Layer 2: the engine's own rule (d) counts the extensions itself.
        let mut trusted = TrustStore::default();
        trusted.replace(&[alice.entry()]).expect("trust");
        let key = raw.public_key();
        let fields = |extensions: Vec<(u16, &[u8])>, declares: bool| {
            let leaf = LeafFields {
                basic_identity: Some(raw.identity.as_slice()),
                signature_key: key.as_slice(),
                unknown_extensions: extensions,
                declares_cert_sig_capability: declares,
            };
            validate_leaf(&leaf, &trusted).map(|cert| cert.device_id)
        };
        assert_eq!(fields(vec![(CERT_SIG_EXT_TYPE, &payload)], true).as_deref(), Ok("alice-phone"));
        assert_eq!(
            fields(vec![(0xF002, b"other"), (CERT_SIG_EXT_TYPE, &payload)], true).as_deref(),
            Ok("alice-phone"),
            "unrelated private extensions are ignored"
        );
        assert_eq!(
            fields(vec![(CERT_SIG_EXT_TYPE, &payload), (CERT_SIG_EXT_TYPE, &payload)], true),
            Err(CertFailure::Extension("extension 0xF001 is duplicated"))
        );
        assert_eq!(
            fields(vec![], true),
            Err(CertFailure::Extension("extension 0xF001 is missing"))
        );
        assert_eq!(
            fields(vec![(0xF002, &payload)], true),
            Err(CertFailure::Extension("extension 0xF001 is missing"))
        );
        assert!(matches!(
            fields(vec![(CERT_SIG_EXT_TYPE, &payload)], false),
            Err(CertFailure::Extension(_))
        ));
        assert!(matches!(
            fields(vec![(CERT_SIG_EXT_TYPE, &payload[..64])], true),
            Err(CertFailure::Extension(_))
        ));
        for gate in [Gate::AddMembers, Gate::Welcome, Gate::Commit, Gate::Application] {
            assert_eq!(
                CertFailure::Extension("extension 0xF001 is duplicated").into_error(gate).code,
                ErrorCode::InvalidDeviceCert
            );
        }
    }

    fn credential_must_be_the_exact_canonical_json() {
        let alice = Master::new("alice", 1);
        let mut engine = device(&alice, "alice-phone", &[&alice]);
        engine.create_group(CONV).expect("create");

        let canonical = |key_hex: &str| {
            format!("{{\"uid\":\"alice\",\"deviceId\":\"alice-tablet\",\"devicePublicKeyHex\":\"{key_hex}\",\"createdAt\":\"{NOW}\"}}")
        };
        type Variant = (&'static str, Box<dyn Fn(&str) -> String>);
        let variants: Vec<Variant> = vec![
            ("space after colon", Box::new(move |k| canonical(k).replace("\":\"", "\": \""))),
            ("trailing space", Box::new(move |k| format!("{} ", canonical(k)))),
            ("leading newline", Box::new(move |k| format!("\n{}", canonical(k)))),
            ("uppercase hex", Box::new(move |k| canonical(&k.to_uppercase()))),
            ("reordered fields", Box::new(|k| format!("{{\"deviceId\":\"alice-tablet\",\"uid\":\"alice\",\"devicePublicKeyHex\":\"{k}\",\"createdAt\":\"{NOW}\"}}"))),
            ("extra field", Box::new(move |k| canonical(k).replace('}', ",\"admin\":true}"))),
            ("missing field", Box::new(|k| format!("{{\"uid\":\"alice\",\"deviceId\":\"alice-tablet\",\"devicePublicKeyHex\":\"{k}\"}}"))),
            ("duplicate field", Box::new(move |k| canonical(k).replace('{', "{\"uid\":\"mallory\","))),
            ("escaped character", Box::new(move |k| canonical(k).replace("alice-tablet", "alice\\u002dtablet"))),
            ("bad timestamp", Box::new(move |k| canonical(k).replace(NOW, "today"))),
            ("not json", Box::new(|_| "alice".to_owned())),
            ("empty", Box::new(|_| String::new())),
        ];
        for (name, make) in variants {
            let forged = Raw::signed_identity(&alice, make);
            assert_eq!(
                code(engine.add_members(CONV, &[forged.key_package()])),
                ErrorCode::InvalidDeviceCert,
                "{name}"
            );
        }
        // Control: the canonical form built the same way is accepted.
        let control = Raw::signed_identity(&alice, canonical);
        engine.add_members(CONV, &[control.key_package()]).expect("canonical control");
        engine.clear_pending_commit(CONV).expect("clear");

        // A uid without a pinned master key is rejected even if "signed".
        let eve = Master::new("eve", 77);
        let stranger = Raw::certified(&eve, "eve-phone");
        assert_eq!(
            code(engine.add_members(CONV, &[stranger.key_package()])),
            ErrorCode::InvalidDeviceCert
        );
    }
}
