//! Requirement 1: two-step provisioning, bad-signature rejection, no raw
//! private key in any API result, identity state round-trip.

mod common;

use chatlyy_crypto_wasm::{
    cert::{hex_decode_key, hex_encode},
    Engine, ErrorCode,
};
use common::*;
use ed25519_dalek::SigningKey;

#[cfg(target_arch = "wasm32")]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

/// Offset of the 32-byte device seed inside an exported identity state with
/// an active device: magic(8) | version(4) | active flag(1) | seed length(4).
const SEED_OFFSET: usize = 8 + 4 + 1 + 4;

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

dual_tests! {
    fn prepare_then_sign_then_finalize() {
        let alice = Master::new("alice", 1);
        let mut engine = Engine::new();
        trust(&mut engine, &[&alice]);

        let prepared = engine.prepare_device("alice", "alice-phone", NOW).expect("prepare");
        assert_eq!(prepared.uid, "alice");
        assert_eq!(prepared.device_id, "alice-phone");
        assert_eq!(prepared.created_at, NOW);
        assert_eq!(prepared.device_public_key_hex.len(), 64);
        assert!(prepared
            .device_public_key_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));

        // Exact canonical JSON and exact signing payload.
        let expected_json = format!(
            "{{\"uid\":\"alice\",\"deviceId\":\"alice-phone\",\"devicePublicKeyHex\":\"{}\",\"createdAt\":\"{}\"}}",
            prepared.device_public_key_hex, NOW
        );
        assert_eq!(prepared.canonical_cert_json, expected_json);
        let mut expected_payload = b"chatlyy.device-cert.v1\n".to_vec();
        expected_payload.extend_from_slice(expected_json.as_bytes());
        assert_eq!(prepared.signing_payload, expected_payload);

        // Nothing works before the master signature arrives.
        assert_eq!(code(engine.generate_key_packages(1)), ErrorCode::DeviceNotReady);
        assert_eq!(code(engine.create_group("c")), ErrorCode::DeviceNotReady);

        let info = engine
            .finalize_device(&alice.sign(&prepared.signing_payload))
            .expect("finalize");
        assert_eq!(info.device_id, "alice-phone");
        assert_eq!(hex_encode(&info.device_public_key), prepared.device_public_key_hex);
        assert_eq!(info.signature_public_key, info.device_public_key);

        // The pending slot is cleared.
        assert_eq!(code(engine.finalize_device(&[0u8; 64])), ErrorCode::NoPendingDevice);

        let kp = parse_key_package(&one_key_package(&mut engine));
        assert_eq!(kp.signature_key, info.device_public_key);
        assert_eq!(kp.identity, expected_json.as_bytes());
    }

    fn bad_signatures_are_rejected_and_leave_the_active_device_alone() {
        let alice = Master::new("alice", 1);
        let mallory = Master::new("alice", 66); // claims the same uid
        let mut engine = device(&alice, "alice-phone", &[&alice]);
        let before = parse_key_package(&one_key_package(&mut engine)).signature_key;

        let prepared = engine.prepare_device("alice", "alice-tablet", NOW).expect("prepare");
        let good = alice.sign(&prepared.signing_payload);

        // Signed by the wrong master key.
        assert_eq!(
            code(engine.finalize_device(&mallory.sign(&prepared.signing_payload))),
            ErrorCode::InvalidMasterSignature
        );
        // Right key, different payload.
        assert_eq!(
            code(engine.finalize_device(&alice.sign(b"chatlyy.device-cert.v1\n{}"))),
            ErrorCode::InvalidMasterSignature
        );
        // Right key, payload without the domain-separation prefix.
        assert_eq!(
            code(engine.finalize_device(&alice.sign(prepared.canonical_cert_json.as_bytes()))),
            ErrorCode::InvalidMasterSignature
        );
        // One flipped bit.
        let mut flipped = good;
        flipped[10] ^= 0x01;
        assert_eq!(code(engine.finalize_device(&flipped)), ErrorCode::InvalidMasterSignature);
        // Wrong lengths.
        for len in [0usize, 1, 63, 65, 128] {
            assert_eq!(
                code(engine.finalize_device(&vec![7u8; len])),
                ErrorCode::InvalidMasterSignature,
                "length {len}"
            );
        }

        // The active device is untouched by all of the above.
        let after = parse_key_package(&one_key_package(&mut engine));
        assert_eq!(after.signature_key, before);
        assert!(
            String::from_utf8(after.identity).expect("utf8").contains("alice-phone")
        );

        // The pending slot survived the failures: the real signature works.
        let info = engine.finalize_device(&good).expect("finalize with the real signature");
        assert_eq!(info.device_id, "alice-tablet");
        assert_ne!(info.device_public_key, before);
    }

    fn finalize_needs_a_pinned_master_key_for_the_uid() {
        let alice = Master::new("alice", 1);
        let bob = Master::new("bob", 2);
        let mut engine = Engine::new();
        assert_eq!(code(engine.finalize_device(&[0u8; 64])), ErrorCode::NoPendingDevice);

        trust(&mut engine, &[&bob]);
        let prepared = engine.prepare_device("alice", "alice-phone", NOW).expect("prepare");
        let signature = alice.sign(&prepared.signing_payload);
        assert_eq!(code(engine.finalize_device(&signature)), ErrorCode::NoTrustedMasterKey);
        trust(&mut engine, &[&alice, &bob]);
        engine.finalize_device(&signature).expect("finalize once the key is pinned");
    }

    fn no_api_result_contains_the_private_key() {
        let alice = Master::new("alice", 1);
        let mut engine = Engine::new();
        trust(&mut engine, &[&alice]);
        let prepared = engine.prepare_device("alice", "alice-phone", NOW).expect("prepare");
        let info = engine
            .finalize_device(&alice.sign(&prepared.signing_payload))
            .expect("finalize");
        let key_packages = engine.generate_key_packages(3).expect("key packages");

        // The private seed exists only inside the exported identity state
        // (which the caller must encrypt). Prove that this really is the
        // private key by deriving the public key from it.
        let state = engine.export_device_identity_state().expect("export");
        let seed: [u8; 32] = state[SEED_OFFSET..SEED_OFFSET + 32].try_into().expect("seed");
        let derived = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        assert_eq!(derived.as_slice(), info.device_public_key.as_slice());

        let seed_hex = hex_encode(&seed);
        assert!(!contains(&prepared.signing_payload, &seed));
        assert!(!contains(&prepared.signing_payload, seed_hex.as_bytes()));
        assert!(!prepared.canonical_cert_json.contains(&seed_hex));
        assert_ne!(prepared.device_public_key_hex, seed_hex);
        assert!(!contains(&info.device_public_key, &seed));
        assert!(!contains(&info.signature_public_key, &seed));
        for kp in &key_packages {
            assert!(!contains(kp, &seed));
        }

        // Group traffic does not leak it either.
        let mut bob = device(&Master::new("bob", 2), "bob-phone", &[&alice, &Master::new("bob", 2)]);
        trust(&mut engine, &[&alice, &Master::new("bob", 2)]);
        engine.create_group("c").expect("create");
        let out = engine.add_members("c", &[one_key_package(&mut bob)]).expect("add");
        assert!(!contains(&out.commit, &seed));
        assert!(!contains(&out.welcome, &seed));
        engine.merge_pending_commit("c").expect("merge");
        let ct = engine.encrypt("c", b"hi").expect("encrypt");
        assert!(!contains(&ct, &seed));
        for member in engine.list_members("c").expect("members") {
            assert!(!contains(&member.signature_public_key, &seed));
        }
    }

    fn identity_state_round_trip_keeps_keys_and_key_packages() {
        let alice = Master::new("alice", 1);
        let bob = Master::new("bob", 2);
        let all = [&alice, &bob];
        let mut original = device(&bob, "bob-phone", &all);
        let key_packages = original.generate_key_packages(3).expect("key packages");
        let state = original.export_device_identity_state().expect("export");
        assert_eq!(&state[..8], b"CHLYDEV1");
        assert_eq!(&state[8..12], &[0, 0, 0, 1]);

        // Fresh engine, as after a tab reload.
        let mut restored = Engine::new();
        trust(&mut restored, &all);
        restored.import_device_identity_state(&state).expect("import");
        assert_eq!(
            parse_key_package(&one_key_package(&mut restored)).signature_key,
            parse_key_package(&key_packages[0]).signature_key
        );

        // A Welcome addressed to a KeyPackage generated BEFORE the export can
        // be opened by the restored engine: the KeyPackage private keys
        // survived the reload.
        let mut inviter = device(&alice, "alice-phone", &all);
        inviter.create_group("c").expect("create");
        let out = inviter.add_members("c", &[key_packages[0].clone()]).expect("add");
        inviter.merge_pending_commit("c").expect("merge");
        assert_eq!(restored.join_from_welcome(&out.welcome).as_deref(), Ok("c"));
        let ct = inviter.encrypt("c", b"welcome back").expect("encrypt");
        let (_, _, _, pt) = expect_application(restored.process("c", &ct).expect("process"));
        assert_eq!(pt, b"welcome back");

        // The one-time KeyPackage was consumed by the join.
        let mut inviter2 = device(&alice, "alice-laptop", &all);
        inviter2.create_group("d").expect("create");
        let again = inviter2.add_members("d", &[key_packages[0].clone()]).expect("add");
        assert_eq!(
            code(restored.join_from_welcome(&again.welcome)),
            ErrorCode::NoMatchingKeyPackage
        );
        // The last-resort KeyPackage (the final one generated) is reusable.
        assert!(parse_key_package(&key_packages[2]).last_resort);
        assert!(!parse_key_package(&key_packages[0]).last_resort);
        for conv in ["e", "f"] {
            let mut other = device(&alice, conv, &all);
            other.create_group(conv).expect("create");
            let out = other.add_members(conv, &[key_packages[2].clone()]).expect("add");
            assert_eq!(restored.join_from_welcome(&out.welcome).as_deref(), Ok(conv));
        }
    }

    fn pending_slot_survives_an_identity_round_trip() {
        let alice = Master::new("alice", 1);
        let mut engine = Engine::new();
        trust(&mut engine, &[&alice]);
        let prepared = engine.prepare_device("alice", "alice-phone", NOW).expect("prepare");
        let state = engine.export_device_identity_state().expect("export");

        let mut restored = Engine::new();
        trust(&mut restored, &[&alice]);
        restored.import_device_identity_state(&state).expect("import");
        assert_eq!(code(restored.generate_key_packages(1)), ErrorCode::DeviceNotReady);
        let info = restored
            .finalize_device(&alice.sign(&prepared.signing_payload))
            .expect("finalize after reload");
        assert_eq!(hex_encode(&info.device_public_key), prepared.device_public_key_hex);
    }

    fn identity_import_fails_closed() {
        let alice = Master::new("alice", 1);
        let mut engine = device(&alice, "alice-phone", &[&alice]);
        let good = engine.export_device_identity_state().expect("export");
        let reference = parse_key_package(&one_key_package(&mut engine)).signature_key;

        let mut target = device(&alice, "alice-other", &[&alice]);
        let untouched = parse_key_package(&one_key_package(&mut target)).signature_key;
        assert_ne!(untouched, reference);

        let mut bad_magic = good.clone();
        bad_magic[0] ^= 0xFF;
        assert_eq!(code(target.import_device_identity_state(&bad_magic)), ErrorCode::StateBadMagic);

        let mut bad_version = good.clone();
        bad_version[11] = 2;
        assert_eq!(
            code(target.import_device_identity_state(&bad_version)),
            ErrorCode::StateBadVersion
        );

        let mut bad_body = good.clone();
        bad_body[SEED_OFFSET + 3] ^= 0x01;
        assert_eq!(
            code(target.import_device_identity_state(&bad_body)),
            ErrorCode::StateBadChecksum
        );

        let mut bad_trailer = good.clone();
        let last = bad_trailer.len() - 1;
        bad_trailer[last] ^= 0x01;
        assert_eq!(
            code(target.import_device_identity_state(&bad_trailer)),
            ErrorCode::StateBadChecksum
        );

        assert_eq!(
            code(target.import_device_identity_state(&good[..good.len() - 7])),
            ErrorCode::StateBadChecksum
        );
        assert_eq!(code(target.import_device_identity_state(&good[..20])), ErrorCode::StateCorrupt);
        assert_eq!(code(target.import_device_identity_state(&[])), ErrorCode::StateCorrupt);

        // Every failure left the target's own identity in place.
        assert_eq!(parse_key_package(&one_key_package(&mut target)).signature_key, untouched);

        // A state whose certificate was signed by a master key that is not
        // the pinned one is refused.
        let mut rotated = Engine::new();
        trust(&mut rotated, &[&Master::new("alice", 99)]);
        assert_eq!(
            code(rotated.import_device_identity_state(&good)),
            ErrorCode::MasterKeyMismatch
        );

        target.import_device_identity_state(&good).expect("the intact state imports");
        assert_eq!(parse_key_package(&one_key_package(&mut target)).signature_key, reference);
    }

    fn malformed_provisioning_inputs_are_rejected() {
        let mut engine = Engine::new();
        let long = "x".repeat(129);
        for (uid, device_id, created_at, expected) in [
            ("", "d", NOW, ErrorCode::InvalidInput),
            ("u", "", NOW, ErrorCode::InvalidInput),
            ("u\"x", "d", NOW, ErrorCode::InvalidInput),
            ("u", "d\\x", NOW, ErrorCode::InvalidInput),
            ("u\n", "d", NOW, ErrorCode::InvalidInput),
            (long.as_str(), "d", NOW, ErrorCode::InputTooLarge),
            ("u", long.as_str(), NOW, ErrorCode::InputTooLarge),
            ("u", "d", "", ErrorCode::InvalidInput),
            ("u", "d", "yesterday", ErrorCode::InvalidInput),
            ("u", "d", "2026-12-28 14:25:00Z", ErrorCode::InvalidInput),
            ("u", "d", "2026-12-28T14:25:00+05:30", ErrorCode::InvalidInput),
            ("u", "d", "2026-13-28T14:25:00Z", ErrorCode::InvalidInput),
            ("u", "d", "2026-12-28T24:25:00Z", ErrorCode::InvalidInput),
            ("u", "d", "2026-12-28T14:25:00.Z", ErrorCode::InvalidInput),
        ] {
            assert_eq!(
                code(engine.prepare_device(uid, device_id, created_at)),
                expected,
                "{uid:?} {device_id:?} {created_at:?}"
            );
        }
        for ok in ["2026-12-28T14:25:00Z", "2026-12-28T14:25:00.123Z", "2026-01-01T00:00:00.000000Z"] {
            engine.prepare_device("u", "d", ok).expect("valid timestamp");
        }
    }

    fn trusted_master_keys_are_validated() {
        let alice = Master::new("alice", 1);
        let mut engine = Engine::new();
        trust(&mut engine, &[&alice]);
        let key = alice.public_hex();
        assert!(hex_decode_key(&key).is_some());

        let bad_sets: Vec<Vec<(String, String)>> = vec![
            vec![("bob".into(), "zz".repeat(32))],
            vec![("bob".into(), key.to_uppercase())],
            vec![("bob".into(), key[..62].to_owned())],
            vec![("bob".into(), format!("{key}00"))],
            vec![("bob".into(), "00".repeat(32))], // small-order point
            vec![("".into(), key.clone())],
            vec![("bob".into(), key.clone()), ("bob".into(), Master::new("bob", 9).public_hex())],
        ];
        for set in bad_sets {
            assert!(engine.set_trusted_master_keys(&set).is_err(), "{set:?}");
        }

        // A rejected update keeps the previous trusted set.
        let prepared = engine.prepare_device("alice", "alice-phone", NOW).expect("prepare");
        engine
            .finalize_device(&alice.sign(&prepared.signing_payload))
            .expect("alice is still trusted");
    }
}
