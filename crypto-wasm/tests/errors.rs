//! Requirement 8: corrupted / truncated ciphertext, wrong `convId`, tampered
//! Welcome and oversized inputs all return structured errors. Zero panics.

mod common;

use chatlyy_crypto_wasm::{limits, Engine, ErrorCode, Processed};
use common::*;

#[cfg(target_arch = "wasm32")]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

const CONV: &str = "conv-errors";

fn pair() -> (Engine, Engine) {
    let alice_m = Master::new("alice", 1);
    let bob_m = Master::new("bob", 2);
    let all = [&alice_m, &bob_m];
    let mut alice = device(&alice_m, "alice-phone", &all);
    let mut bob = device(&bob_m, "bob-phone", &all);
    alice.create_group(CONV).expect("create");
    add_and_join(&mut alice, &mut bob, CONV);
    (alice, bob)
}

/// Deterministic pseudo-random bytes for fuzz-style inputs (not security
/// relevant: only used to generate garbage).
fn garbage(seed: u32, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            (state >> 24) as u8
        })
        .collect()
}

dual_tests! {
    fn corrupted_and_truncated_ciphertexts_are_rejected() {
        let (mut alice, mut bob) = pair();
        let ct = alice.encrypt(CONV, b"integrity matters").expect("encrypt");

        let acceptable = [
            ErrorCode::InvalidMessage,
            ErrorCode::DecryptionFailed,
            ErrorCode::WrongConvId,
            ErrorCode::UnexpectedMessageType,
        ];
        // Flip one bit at every position: never a panic, never a plaintext.
        for position in 0..ct.len() {
            let mut bad = ct.clone();
            bad[position] ^= 0x04;
            match bob.process(CONV, &bad) {
                Err(e) => assert!(acceptable.contains(&e.code), "flip at {position}: {e}"),
                Ok(Processed::Application { .. }) | Ok(Processed::Commit { .. }) => {
                    panic!("flip at {position} was accepted")
                }
                Ok(Processed::Ignored { .. }) => {}
            }
        }
        // Every truncation.
        for len in 0..ct.len() {
            let e = bob.process(CONV, &ct[..len]).expect_err("truncated message accepted");
            assert!(acceptable.contains(&e.code), "truncated to {len}: {e}");
        }
        // Trailing bytes.
        let mut extended = ct.clone();
        extended.push(0);
        assert_eq!(code(bob.process(CONV, &extended)), ErrorCode::InvalidMessage);
        // Garbage of many sizes.
        for seed in 0..200u32 {
            let bytes = garbage(seed, (seed as usize * 7) % 600);
            assert!(bob.process(CONV, &bytes).is_err(), "garbage {seed} accepted");
        }
        assert_eq!(code(bob.process(CONV, &[])), ErrorCode::InvalidMessage);

        // None of the above damaged the group: the real message still works.
        let (_, _, _, pt) = expect_application(bob.process(CONV, &ct).expect("intact message"));
        assert_eq!(pt, b"integrity matters");
    }

    fn wrong_conv_id_is_rejected() {
        let (mut alice, mut bob) = pair();
        alice.create_group("other").expect("create");
        add_and_join(&mut alice, &mut bob, "other");

        let ct = alice.encrypt(CONV, b"for conv-errors").expect("encrypt");
        assert_eq!(code(bob.process("other", &ct)), ErrorCode::WrongConvId);
        assert_eq!(code(bob.process("unknown", &ct)), ErrorCode::GroupNotFound);
        assert_eq!(code(bob.process("", &ct)), ErrorCode::InvalidInput);

        for conv in ["unknown", ""] {
            assert!(bob.encrypt(conv, b"x").is_err());
            assert!(bob.list_members(conv).is_err());
            assert!(bob.export_state(conv).is_err());
            assert!(bob.has_pending_commit(conv).is_err());
            assert!(bob.merge_pending_commit(conv).is_err());
            assert!(bob.clear_pending_commit(conv).is_err());
            assert!(bob.remove_members(conv, &["x".to_owned()]).is_err());
            assert!(bob.add_members(conv, &[vec![1, 2, 3]]).is_err());
        }
        assert_eq!(code(alice.create_group(CONV)), ErrorCode::GroupExists);

        // The message is still good for the right conversation.
        let (_, _, _, pt) = expect_application(bob.process(CONV, &ct).expect("right conv"));
        assert_eq!(pt, b"for conv-errors");
    }

    fn wrong_message_kinds_are_rejected() {
        let alice_m = Master::new("alice", 1);
        let bob_m = Master::new("bob", 2);
        let all = [&alice_m, &bob_m];
        let mut alice = device(&alice_m, "alice-phone", &all);
        let mut bob = device(&bob_m, "bob-phone", &all);
        alice.create_group(CONV).expect("create");
        let kp = one_key_package(&mut bob);
        let out = alice.add_members(CONV, std::slice::from_ref(&kp)).expect("add");
        alice.merge_pending_commit(CONV).expect("merge");
        let ct = alice.encrypt(CONV, b"x").expect("encrypt");

        assert_eq!(code(alice.process(CONV, &out.welcome)), ErrorCode::UnexpectedMessageType);
        assert_eq!(code(alice.process(CONV, &kp)), ErrorCode::UnexpectedMessageType);
        assert_eq!(code(bob.join_from_welcome(&kp)), ErrorCode::UnexpectedMessageType);
        assert_eq!(code(bob.join_from_welcome(&ct)), ErrorCode::UnexpectedMessageType);
        assert_eq!(code(bob.join_from_welcome(&out.commit)), ErrorCode::UnexpectedMessageType);
        assert_eq!(code(alice.add_members(CONV, std::slice::from_ref(&out.welcome))), ErrorCode::InvalidKeyPackage);
        assert_eq!(code(alice.add_members(CONV, &[ct])), ErrorCode::InvalidKeyPackage);
        assert_eq!(code(alice.add_members(CONV, &[vec![]])), ErrorCode::InvalidKeyPackage);
        assert_eq!(code(alice.add_members(CONV, &[])), ErrorCode::InvalidInput);
        assert_eq!(code(alice.add_members(CONV, &[kp])), ErrorCode::DuplicateMember);

        // A Welcome for somebody else.
        let mut carol = device(&Master::new("alice", 1), "alice-tablet", &all);
        assert_eq!(code(carol.join_from_welcome(&out.welcome)), ErrorCode::NoMatchingKeyPackage);

        assert_eq!(bob.join_from_welcome(&out.welcome).as_deref(), Ok(CONV));
        assert_eq!(code(bob.join_from_welcome(&out.welcome)), ErrorCode::GroupExists);
    }

    fn tampered_welcome_is_rejected() {
        let alice_m = Master::new("alice", 1);
        let bob_m = Master::new("bob", 2);
        let all = [&alice_m, &bob_m];
        let mut alice = device(&alice_m, "alice-phone", &all);
        let mut bob = device(&bob_m, "bob-phone", &all);
        alice.create_group(CONV).expect("create");
        let out = alice.add_members(CONV, &[one_key_package(&mut bob)]).expect("add");
        alice.merge_pending_commit(CONV).expect("merge");
        let welcome = out.welcome;

        // Flip one bit at every position of the Welcome.
        for position in 0..welcome.len() {
            let mut bad = welcome.clone();
            bad[position] ^= 0x10;
            let e = bob.join_from_welcome(&bad).expect_err("tampered Welcome accepted");
            assert!(!e.message.is_empty(), "flip at {position}");
            assert_eq!(code(bob.list_members(CONV)), ErrorCode::GroupNotFound, "flip at {position}");
        }
        for len in (0..welcome.len()).step_by(7) {
            assert!(bob.join_from_welcome(&welcome[..len]).is_err(), "truncated to {len}");
        }
        for seed in 0..100u32 {
            assert!(bob.join_from_welcome(&garbage(seed, (seed as usize * 13) % 900)).is_err());
        }

        // The failed attempts neither joined nor burned the KeyPackage.
        assert_eq!(bob.join_from_welcome(&welcome).as_deref(), Ok(CONV));
        let ct = alice.encrypt(CONV, b"finally").expect("encrypt");
        let (_, _, _, pt) = expect_application(bob.process(CONV, &ct).expect("process"));
        assert_eq!(pt, b"finally");
    }

    fn oversized_inputs_are_rejected_before_parsing() {
        let (mut alice, mut bob) = pair();
        let too_large = |r: Result<(), chatlyy_crypto_wasm::CryptoError>, what: &str| {
            assert_eq!(r.expect_err(what).code, ErrorCode::InputTooLarge, "{what}");
        };

        too_large(
            alice.encrypt(CONV, &vec![0u8; limits::MAX_PLAINTEXT_BYTES + 1]).map(|_| ()),
            "plaintext",
        );
        alice
            .encrypt(CONV, &vec![0u8; limits::MAX_PLAINTEXT_BYTES])
            .expect("plaintext at the limit");
        too_large(
            bob.process(CONV, &vec![0u8; limits::MAX_MESSAGE_BYTES + 1]).map(|_| ()),
            "message",
        );
        too_large(
            bob.join_from_welcome(&vec![0u8; limits::MAX_WELCOME_BYTES + 1]).map(|_| ()),
            "welcome",
        );
        too_large(
            alice
                .add_members(CONV, &[vec![0u8; limits::MAX_KEY_PACKAGE_BYTES + 1]])
                .map(|_| ()),
            "key package",
        );
        too_large(
            alice
                .add_members(CONV, &vec![vec![0u8; 4]; limits::MAX_ADD_MEMBERS + 1])
                .map(|_| ()),
            "key package count",
        );
        too_large(
            alice
                .remove_members(CONV, &vec!["d".to_owned(); limits::MAX_REMOVE_MEMBERS + 1])
                .map(|_| ()),
            "device id count",
        );
        too_large(
            alice.generate_key_packages(limits::MAX_KEY_PACKAGES_PER_CALL + 1).map(|_| ()),
            "key package request",
        );
        assert_eq!(code(alice.generate_key_packages(0)), ErrorCode::InvalidInput);
        let long_conv = "c".repeat(limits::MAX_CONV_ID_BYTES + 1);
        too_large(alice.create_group(&long_conv), "convId");
        too_large(alice.encrypt(&long_conv, b"x").map(|_| ()), "convId");
        too_large(
            alice
                .prepare_device(&"u".repeat(limits::MAX_UID_BYTES + 1), "d", NOW)
                .map(|_| ()),
            "uid",
        );
        too_large(
            alice
                .prepare_device("u", &"d".repeat(limits::MAX_DEVICE_ID_BYTES + 1), NOW)
                .map(|_| ()),
            "deviceId",
        );
        too_large(
            alice.import_device_identity_state(&vec![0u8; limits::MAX_IDENTITY_STATE_BYTES + 1]),
            "identity state",
        );
        too_large(
            alice.import_state(&vec![0u8; limits::MAX_GROUP_STATE_BYTES + 1]),
            "group state",
        );
        let many: Vec<(String, String)> = (0..=limits::MAX_TRUSTED_KEYS)
            .map(|i| (format!("u{i}"), "00".repeat(32)))
            .collect();
        too_large(alice.set_trusted_master_keys(&many), "trusted keys");

        // The engine is still healthy afterwards.
        let ct = alice.encrypt(CONV, b"still fine").expect("encrypt");
        let (_, _, _, pt) = expect_application(bob.process(CONV, &ct).expect("process"));
        assert_eq!(pt, b"still fine");
    }

    fn garbage_state_blobs_never_panic() {
        let (mut alice, _) = pair();
        let identity = alice.export_device_identity_state().expect("identity");
        let group = alice.export_state(CONV).expect("group");
        for seed in 0..150u32 {
            let bytes = garbage(seed, (seed as usize * 11) % 700);
            assert!(alice.import_state(&bytes).is_err());
            assert!(alice.import_device_identity_state(&bytes).is_err());
        }
        // Valid framing, hostile payload: re-seal garbage with a correct
        // header and checksum so it gets past the trailer check.
        for seed in 0..150u32 {
            let payload = garbage(seed, (seed as usize * 5) % 400);
            let sealed_group = chatlyy_crypto_wasm::codec::seal(b"CHLYGRP1", 1, &payload);
            let sealed_identity = chatlyy_crypto_wasm::codec::seal(b"CHLYDEV1", 1, &payload);
            assert_eq!(code(alice.import_state(&sealed_group)), ErrorCode::StateCorrupt, "seed {seed}");
            assert_eq!(
                code(alice.import_device_identity_state(&sealed_identity)),
                ErrorCode::StateCorrupt,
                "seed {seed}"
            );
        }
        // The engine kept its real state through all of it.
        alice.import_device_identity_state(&identity).expect("identity");
        alice.import_state(&group).expect("group");
        alice.encrypt(CONV, b"ok").expect("encrypt");
    }
}
