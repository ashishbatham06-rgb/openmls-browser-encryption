//! Requirement 4: CSPRNG check. In the browser run this proves that the
//! `crypto.getRandomValues` backend is wired: every generated key and
//! KeyPackage is non-zero and unique.

mod common;

use std::collections::HashSet;

use chatlyy_crypto_wasm::Engine;
use common::*;

#[cfg(target_arch = "wasm32")]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

fn assert_random(label: &str, value: &[u8]) {
    assert!(value.len() >= 32, "{label}: at least 32 bytes");
    assert!(
        value.iter().any(|b| *b != 0),
        "{label}: must not be all zero"
    );
    let distinct: HashSet<u8> = value.iter().copied().collect();
    assert!(distinct.len() > 8, "{label}: suspiciously low entropy");
}

dual_tests! {
    fn device_keys_are_non_zero_and_unique() {
        let alice = Master::new("alice", 1);
        let mut keys = HashSet::new();
        for i in 0..24 {
            let mut engine = Engine::new();
            trust(&mut engine, &[&alice]);
            let prepared = engine
                .prepare_device("alice", &format!("device-{i}"), NOW)
                .expect("prepare");
            let key = chatlyy_crypto_wasm::cert::hex_decode_key(&prepared.device_public_key_hex)
                .expect("hex key");
            assert_random("device public key", &key);
            assert!(keys.insert(key), "device key {i} repeated");

            // Re-preparing in the same engine also yields a new key.
            let again = engine.prepare_device("alice", "again", NOW).expect("prepare");
            let key = chatlyy_crypto_wasm::cert::hex_decode_key(&again.device_public_key_hex)
                .expect("hex key");
            assert!(keys.insert(key), "re-prepared key repeated");
        }
    }

    fn key_packages_are_non_zero_and_unique() {
        let alice = Master::new("alice", 1);
        let mut engine = device(&alice, "alice-phone", &[&alice]);
        let key_packages = engine.generate_key_packages(101).expect("101 KeyPackages");
        assert_eq!(key_packages.len(), 101);

        let mut bytes = HashSet::new();
        let mut init_keys = HashSet::new();
        let mut encryption_keys = HashSet::new();
        let mut last_resort = 0;
        for kp in &key_packages {
            let view = parse_key_package(kp);
            assert_random("HPKE init key", &view.init_key);
            assert_random("HPKE encryption key", &view.encryption_key);
            assert_ne!(view.init_key, view.encryption_key);
            assert!(bytes.insert(kp.clone()), "KeyPackage repeated");
            assert!(init_keys.insert(view.init_key), "init key repeated");
            assert!(encryption_keys.insert(view.encryption_key), "encryption key repeated");
            last_resort += usize::from(view.last_resort);
        }
        assert_eq!(last_resort, 1, "100 one-time + 1 last-resort");
        assert!(parse_key_package(&key_packages[100]).last_resort);
    }

    fn ciphertexts_and_commits_are_randomised() {
        let alice_m = Master::new("alice", 1);
        let bob_m = Master::new("bob", 2);
        let all = [&alice_m, &bob_m];
        let mut alice = device(&alice_m, "alice-phone", &all);
        let mut bob = device(&bob_m, "bob-phone", &all);
        alice.create_group("c").expect("create");
        add_and_join(&mut alice, &mut bob, "c");

        let mut seen = HashSet::new();
        for _ in 0..16 {
            let ct = alice.encrypt("c", b"same plaintext").expect("encrypt");
            assert!(seen.insert(ct), "ciphertext repeated");
        }

        // Two engines given identical inputs still produce different commits.
        let kp = one_key_package(&mut bob);
        let mut a = device(&alice_m, "alice-a", &all);
        let mut b = device(&alice_m, "alice-b", &all);
        a.create_group("same").expect("create");
        b.create_group("same").expect("create");
        let out_a = a.add_members("same", std::slice::from_ref(&kp)).expect("add");
        let out_b = b.add_members("same", &[kp]).expect("add");
        assert_ne!(out_a.commit, out_b.commit);
        assert_ne!(out_a.welcome, out_b.welcome);
    }
}
