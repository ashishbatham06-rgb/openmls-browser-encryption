//! Requirement 7: the mandatory group configuration is really in effect:
//! 128-byte padding, MaxEpochs(5), out-of-order window 10, replay rejection.

mod common;

use chatlyy_crypto_wasm::{Engine, ErrorCode};
use common::*;

#[cfg(target_arch = "wasm32")]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

const CONV: &str = "conv-config";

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

/// Alice advances the group by one epoch and Bob follows.
fn advance(alice: &mut Engine, bob: &mut Engine) {
    let commit = alice.self_update(CONV).expect("selfUpdate");
    alice.merge_pending_commit(CONV).expect("merge");
    expect_commit(bob.process(CONV, &commit).expect("bob follows"));
}

dual_tests! {
    fn padding_is_128_bytes() {
        let (mut alice, mut bob) = pair();
        let mut lengths = Vec::new();
        for size in [0usize, 1, 2, 17, 50, 51, 300, 301, 1000, 5000] {
            let plaintext = vec![0x41u8; size];
            let ct = alice.encrypt(CONV, &plaintext).expect("encrypt");
            let (_, _, _, pt) = expect_application(bob.process(CONV, &ct).expect("process"));
            assert_eq!(pt, plaintext, "padding is stripped on decryption");
            lengths.push((size, ct.len()));
        }
        // Ciphertext sizes only ever move in whole 128-byte blocks...
        let base = lengths[0].1;
        for (size, len) in &lengths {
            assert_eq!((len - base) % 128, 0, "plaintext {size} -> ciphertext {len}");
        }
        // ...so short messages of different lengths are indistinguishable...
        assert_eq!(lengths[0].1, lengths[1].1);
        assert_eq!(lengths[1].1, lengths[2].1);
        assert_eq!(lengths[2].1, lengths[3].1);
        // ...and the size grows by exactly the number of blocks needed.
        // ...while large size differences still show up, block by block.
        assert!(lengths[4].1 < lengths[6].1 && lengths[6].1 < lengths[8].1);
        let growth = lengths[9].1 - lengths[8].1;
        assert!((4000 - 127..=4000 + 127).contains(&growth), "grew by {growth}");
    }

    fn past_epochs_n_minus_5_decrypts_and_n_minus_6_fails() {
        // N-5: a message from 5 epochs ago is still decryptable.
        let (mut alice, mut bob) = pair();
        let old = alice.encrypt(CONV, b"five epochs old").expect("encrypt");
        let sent_in = alice.epoch(CONV).expect("epoch");
        for _ in 0..5 {
            advance(&mut alice, &mut bob);
        }
        assert_eq!(bob.epoch(CONV), Ok(sent_in + 5));
        let (_, _, epoch, pt) = expect_application(bob.process(CONV, &old).expect("N-5 decrypts"));
        assert_eq!((epoch, pt.as_slice()), (sent_in, b"five epochs old".as_slice()));

        // N-6: one epoch further back and the secrets are gone.
        let (mut alice, mut bob) = pair();
        let old = alice.encrypt(CONV, b"six epochs old").expect("encrypt");
        let sent_in = alice.epoch(CONV).expect("epoch");
        for _ in 0..6 {
            advance(&mut alice, &mut bob);
        }
        assert_eq!(bob.epoch(CONV), Ok(sent_in + 6));
        assert_eq!(code(bob.process(CONV, &old)), ErrorCode::DecryptionFailed);

        // The limit survives a persist/reload cycle.
        let (mut alice, mut bob) = pair();
        let five = alice.encrypt(CONV, b"kept").expect("encrypt");
        advance(&mut alice, &mut bob);
        let six_later = alice.encrypt(CONV, b"kept too").expect("encrypt");
        for _ in 0..4 {
            advance(&mut alice, &mut bob);
        }
        let identity = bob.export_device_identity_state().expect("identity");
        let state = bob.export_state(CONV).expect("state");
        let mut bob = Engine::new();
        trust(&mut bob, &[&Master::new("alice", 1), &Master::new("bob", 2)]);
        bob.import_device_identity_state(&identity).expect("identity");
        bob.import_state(&state).expect("state");
        expect_application(bob.process(CONV, &five).expect("N-5 after reload"));
        advance(&mut alice, &mut bob);
        expect_application(bob.process(CONV, &six_later).expect("still N-5"));
        advance(&mut alice, &mut bob);
        assert_eq!(code(bob.process(CONV, &six_later)), ErrorCode::DecryptionFailed);
    }

    fn out_of_order_window_of_10_and_replay_rejection() {
        let (mut alice, mut bob) = pair();
        let messages: Vec<Vec<u8>> = (0..12u8)
            .map(|i| alice.encrypt(CONV, &[i]).expect("encrypt"))
            .collect();

        // OpenMLS keeps a window of `out_of_order_tolerance` = 10 generations
        // per sender: the newest one received plus the 9 before it.
        // Deliver generation 9 first, then the 9 earlier ones in reverse.
        let read = |bob: &mut Engine, i: usize| -> Result<Vec<u8>, ErrorCode> {
            bob.process(CONV, &messages[i])
                .map(|p| expect_application(p).3)
                .map_err(|e| e.code)
        };
        assert_eq!(read(&mut bob, 9), Ok(vec![9]));
        for i in (0..9).rev() {
            assert_eq!(read(&mut bob, i), Ok(vec![i as u8]), "generation {i} within the window");
        }
        assert_eq!(read(&mut bob, 11), Ok(vec![11]), "a gap ahead is fine");
        assert_eq!(read(&mut bob, 10), Ok(vec![10]), "and can be filled afterwards");

        // Every one of them is now a replay.
        for i in 0..12 {
            assert_eq!(read(&mut bob, i), Err(ErrorCode::DecryptionFailed), "replay of {i}");
        }

        // Just outside the window: the 11th-newest generation is gone.
        let (mut alice, mut bob) = pair();
        let messages: Vec<Vec<u8>> = (0..13u8)
            .map(|i| alice.encrypt(CONV, &[i]).expect("encrypt"))
            .collect();
        let read = |bob: &mut Engine, i: usize| -> Result<Vec<u8>, ErrorCode> {
            bob.process(CONV, &messages[i])
                .map(|p| expect_application(p).3)
                .map_err(|e| e.code)
        };
        assert_eq!(read(&mut bob, 10), Ok(vec![10]));
        assert_eq!(read(&mut bob, 0), Err(ErrorCode::DecryptionFailed), "outside the window");
        assert_eq!(read(&mut bob, 1), Ok(vec![1]), "oldest generation inside the window");
        assert_eq!(read(&mut bob, 12), Ok(vec![12]));
        assert_eq!(read(&mut bob, 2), Err(ErrorCode::DecryptionFailed), "the window moved on");
        assert_eq!(read(&mut bob, 3), Ok(vec![3]));

        // A replay is rejected in-order as well, and after a reload.
        let (mut alice, mut bob) = pair();
        let ct = alice.encrypt(CONV, b"once").expect("encrypt");
        expect_application(bob.process(CONV, &ct).expect("first delivery"));
        assert_eq!(code(bob.process(CONV, &ct)), ErrorCode::DecryptionFailed);
        let identity = bob.export_device_identity_state().expect("identity");
        let state = bob.export_state(CONV).expect("state");
        let mut bob = Engine::new();
        trust(&mut bob, &[&Master::new("alice", 1), &Master::new("bob", 2)]);
        bob.import_device_identity_state(&identity).expect("identity");
        bob.import_state(&state).expect("state");
        assert_eq!(code(bob.process(CONV, &ct)), ErrorCode::DecryptionFailed);
    }

    fn forward_distance_is_capped_at_1000() {
        let (mut alice, mut bob) = pair();
        let mut last = Vec::new();
        for _ in 0..1002 {
            last = alice.encrypt(CONV, b"x").expect("encrypt");
        }
        assert!(!last.is_empty());
        // Generation 1001 is more than 1000 ahead of Bob's ratchet head.
        assert_eq!(code(bob.process(CONV, &last)), ErrorCode::DecryptionFailed);

        let (mut alice, mut bob) = pair();
        for _ in 0..1000 {
            alice.encrypt(CONV, b"x").expect("encrypt");
        }
        let last = alice.encrypt(CONV, b"edge").expect("encrypt");
        // Generation 1000 is exactly 1000 ahead: allowed.
        let (_, _, _, pt) = expect_application(bob.process(CONV, &last).expect("edge"));
        assert_eq!(pt, b"edge");
    }
}
