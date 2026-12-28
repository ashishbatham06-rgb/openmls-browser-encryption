//! Requirement 6: pending-commit crash recovery.

mod common;

use chatlyy_crypto_wasm::{Engine, ErrorCode};
use common::*;

#[cfg(target_arch = "wasm32")]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

const CONV: &str = "conv-pending";

/// Simulates a tab reload: a brand new engine restored from persisted blobs.
fn reload(identity: &[u8], groups: &[&[u8]], trusted: &[&Master]) -> Engine {
    let mut engine = Engine::new();
    trust(&mut engine, trusted);
    engine
        .import_device_identity_state(identity)
        .expect("import identity");
    for group in groups {
        engine.import_state(group).expect("import group");
    }
    engine
}

dual_tests! {
    fn staged_commit_survives_a_crash_and_can_be_merged() {
        let alice_m = Master::new("alice", 1);
        let bob_m = Master::new("bob", 2);
        let all = [&alice_m, &bob_m];
        let mut alice = device(&alice_m, "alice-phone", &all);
        let mut bob = device(&bob_m, "bob-phone", &all);

        alice.create_group(CONV).expect("create");
        let identity = alice.export_device_identity_state().expect("export identity");
        let out = alice.add_members(CONV, &[one_key_package(&mut bob)]).expect("add");
        assert_eq!(alice.has_pending_commit(CONV), Ok(true));

        // Persist BEFORE sending (Flow B step 4), then crash.
        let persisted = alice.export_state(CONV).expect("export");
        assert_eq!(&persisted[..8], b"CHLYGRP1");
        drop(alice);

        // Flow E: fresh engine instance.
        let mut alice = reload(&identity, &[&persisted], &all);
        assert_eq!(alice.has_pending_commit(CONV), Ok(true));
        assert_eq!(alice.epoch(CONV), Ok(0));
        let pending = alice.pending_commit(CONV).expect("pending").expect("some");
        assert_eq!(pending.base_epoch, 0);
        assert_eq!(pending.commit, out.commit, "exact same commit bytes can be resent");
        assert_eq!(pending.welcome.as_deref(), Some(out.welcome.as_slice()));

        // Server says the commit was accepted at baseEpoch.
        alice.merge_pending_commit(CONV).expect("merge after reload");
        assert_eq!(alice.has_pending_commit(CONV), Ok(false));
        assert_eq!(alice.pending_commit(CONV), Ok(None));
        assert_eq!(alice.epoch(CONV), Ok(1));
        assert_eq!(code(alice.merge_pending_commit(CONV)), ErrorCode::NoPendingCommit);

        // The merged group is fully functional in both directions.
        assert_eq!(bob.join_from_welcome(&pending.welcome.expect("welcome")).as_deref(), Ok(CONV));
        let ct = alice.encrypt(CONV, b"after recovery").expect("encrypt");
        let (_, _, epoch, pt) = expect_application(bob.process(CONV, &ct).expect("process"));
        assert_eq!((epoch, pt.as_slice()), (1, b"after recovery".as_slice()));
        let ct = bob.encrypt(CONV, b"ack").expect("encrypt");
        let (_, dev, _, pt) = expect_application(alice.process(CONV, &ct).expect("process"));
        assert_eq!((dev.as_str(), pt.as_slice()), ("bob-phone", b"ack".as_slice()));

        // Steady-state round trip: ratchet state survives another reload.
        let identity = alice.export_device_identity_state().expect("export identity");
        let persisted = alice.export_state(CONV).expect("export");
        let mut alice = reload(&identity, &[&persisted], &all);
        let ct = bob.encrypt(CONV, b"second").expect("encrypt");
        let (_, _, _, pt) = expect_application(alice.process(CONV, &ct).expect("process"));
        assert_eq!(pt, b"second");
        let ct = alice.encrypt(CONV, b"third").expect("encrypt");
        let (_, _, _, pt) = expect_application(bob.process(CONV, &ct).expect("process"));
        assert_eq!(pt, b"third");
    }

    fn rejected_commit_is_cleared_then_competing_commit_then_retry() {
        let alice_m = Master::new("alice", 1);
        let bob_m = Master::new("bob", 2);
        let carol_m = Master::new("carol", 3);
        let dave_m = Master::new("dave", 4);
        let all = [&alice_m, &bob_m, &carol_m, &dave_m];
        let mut alice = device(&alice_m, "alice-phone", &all);
        let mut bob = device(&bob_m, "bob-phone", &all);
        let mut carol = device(&carol_m, "carol-phone", &all);
        let mut dave = device(&dave_m, "dave-phone", &all);

        alice.create_group(CONV).expect("create");
        add_and_join(&mut alice, &mut bob, CONV);
        assert_eq!((alice.epoch(CONV), bob.epoch(CONV)), (Ok(1), Ok(1)));

        // Alice and Bob commit concurrently at epoch 1.
        let carol_kp = one_key_package(&mut carol);
        let alice_attempt = alice.add_members(CONV, std::slice::from_ref(&carol_kp)).expect("alice stages");
        let bob_attempt = bob.add_members(CONV, &[one_key_package(&mut dave)]).expect("bob stages");

        // A second staged commit is refused while one is pending.
        assert_eq!(
            code(alice.add_members(CONV, std::slice::from_ref(&carol_kp))),
            ErrorCode::PendingCommitExists
        );
        assert_eq!(code(alice.self_update(CONV)), ErrorCode::PendingCommitExists);
        assert_eq!(
            code(alice.remove_members(CONV, &["bob-phone".to_owned()])),
            ErrorCode::PendingCommitExists
        );

        // Alice crashes with her commit staged.
        let identity = alice.export_device_identity_state().expect("export identity");
        let persisted = alice.export_state(CONV).expect("export");
        let mut alice = reload(&identity, &[&persisted], &all);
        assert_eq!(alice.has_pending_commit(CONV), Ok(true));

        // The server accepted Bob's commit; Alice's got STALE_EPOCH.
        bob.merge_pending_commit(CONV).expect("bob merges");
        alice.clear_pending_commit(CONV).expect("clear");
        assert_eq!(alice.has_pending_commit(CONV), Ok(false));
        assert_eq!(alice.epoch(CONV), Ok(1), "clearing does not advance the epoch");
        alice.clear_pending_commit(CONV).expect("clearing twice is harmless");
        assert_eq!(code(alice.merge_pending_commit(CONV)), ErrorCode::NoPendingCommit);

        // Alice processes the competing commit...
        let (epoch, added, removed) =
            expect_commit(alice.process(CONV, &bob_attempt.commit).expect("competing commit"));
        assert_eq!((epoch, removed.len()), (2, 0));
        assert_eq!(added, vec!["dave-phone".to_owned()]);
        assert_eq!(dave.join_from_welcome(&bob_attempt.welcome).as_deref(), Ok(CONV));

        // ...and retries. The retry is a NEW commit on the new epoch.
        let retry = alice.add_members(CONV, &[carol_kp]).expect("retry");
        assert_ne!(retry.commit, alice_attempt.commit);
        alice.merge_pending_commit(CONV).expect("merge retry");
        assert_eq!(alice.epoch(CONV), Ok(3));
        for member in [&mut bob, &mut dave] {
            let (epoch, added, _) = expect_commit(member.process(CONV, &retry.commit).expect("retry commit"));
            assert_eq!(epoch, 3);
            assert_eq!(added, vec!["carol-phone".to_owned()]);
        }
        assert_eq!(carol.join_from_welcome(&retry.welcome).as_deref(), Ok(CONV));

        // The abandoned commit and its Welcome are dead.
        assert_eq!(code(bob.process(CONV, &alice_attempt.commit)), ErrorCode::DecryptionFailed);
        let mut late = device(&carol_m, "carol-tablet", &all);
        assert!(late.join_from_welcome(&alice_attempt.welcome).is_err());

        // All four members converge.
        let reference = alice.list_members(CONV).expect("members");
        assert_eq!(reference.len(), 4);
        for member in [&bob, &carol, &dave] {
            assert_eq!(member.list_members(CONV).expect("members"), reference);
        }
        let ct = carol.encrypt(CONV, b"all four").expect("encrypt");
        for member in [&mut alice, &mut bob, &mut dave] {
            let (_, dev, epoch, pt) = expect_application(member.process(CONV, &ct).expect("process"));
            assert_eq!((dev.as_str(), epoch, pt.as_slice()), ("carol-phone", 3, b"all four".as_slice()));
        }
    }

    fn remote_commit_supersedes_a_staged_local_commit() {
        // If the caller processes the winning commit without clearing first,
        // the staged local commit is dropped rather than left dangling.
        let alice_m = Master::new("alice", 1);
        let bob_m = Master::new("bob", 2);
        let all = [&alice_m, &bob_m];
        let mut alice = device(&alice_m, "alice-phone", &all);
        let mut bob = device(&bob_m, "bob-phone", &all);
        alice.create_group(CONV).expect("create");
        add_and_join(&mut alice, &mut bob, CONV);

        alice.self_update(CONV).expect("alice stages");
        let winner = bob.self_update(CONV).expect("bob stages");
        bob.merge_pending_commit(CONV).expect("bob merges");

        expect_commit(alice.process(CONV, &winner).expect("process winner"));
        assert_eq!(alice.has_pending_commit(CONV), Ok(false));
        assert_eq!(alice.pending_commit(CONV), Ok(None));
        assert_eq!((alice.epoch(CONV), bob.epoch(CONV)), (Ok(2), Ok(2)));
        let ct = alice.encrypt(CONV, b"in sync").expect("encrypt");
        let (_, _, _, pt) = expect_application(bob.process(CONV, &ct).expect("process"));
        assert_eq!(pt, b"in sync");
    }

    fn group_state_import_fails_closed() {
        let alice_m = Master::new("alice", 1);
        let bob_m = Master::new("bob", 2);
        let all = [&alice_m, &bob_m];
        let mut alice = device(&alice_m, "alice-phone", &all);
        let mut bob = device(&bob_m, "bob-phone", &all);
        alice.create_group(CONV).expect("create");
        add_and_join(&mut alice, &mut bob, CONV);
        let identity = alice.export_device_identity_state().expect("export identity");
        let good = alice.export_state(CONV).expect("export");

        let mut fresh = Engine::new();
        trust(&mut fresh, &all);
        // Group state needs the identity first.
        assert_eq!(code(fresh.import_state(&good)), ErrorCode::DeviceNotReady);
        fresh.import_device_identity_state(&identity).expect("identity");

        let mut bad_magic = good.clone();
        bad_magic[3] ^= 0x20;
        assert_eq!(code(fresh.import_state(&bad_magic)), ErrorCode::StateBadMagic);
        // An identity blob is not a group blob and vice versa.
        assert_eq!(code(fresh.import_state(&identity)), ErrorCode::StateBadMagic);
        assert_eq!(code(fresh.import_device_identity_state(&good)), ErrorCode::StateBadMagic);

        let mut bad_version = good.clone();
        bad_version[8..12].copy_from_slice(&2u32.to_be_bytes());
        assert_eq!(code(fresh.import_state(&bad_version)), ErrorCode::StateBadVersion);
        let mut zero_version = good.clone();
        zero_version[8..12].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(code(fresh.import_state(&zero_version)), ErrorCode::StateBadVersion);

        for position in [12, 40, good.len() / 2, good.len() - 33, good.len() - 32, good.len() - 1] {
            let mut flipped = good.clone();
            flipped[position] ^= 0x01;
            assert_eq!(
                code(fresh.import_state(&flipped)),
                ErrorCode::StateBadChecksum,
                "flip at {position}"
            );
        }
        for cut in [1, 31, 32, 33, good.len() / 2] {
            assert_eq!(
                code(fresh.import_state(&good[..good.len() - cut])),
                ErrorCode::StateBadChecksum,
                "truncated by {cut}"
            );
        }
        assert_eq!(code(fresh.import_state(&good[..43])), ErrorCode::StateCorrupt);
        assert_eq!(code(fresh.import_state(&[])), ErrorCode::StateCorrupt);

        // Nothing was loaded by any failed attempt.
        assert_eq!(code(fresh.list_members(CONV)), ErrorCode::GroupNotFound);

        // Bob's device cannot adopt Alice's group state.
        assert_eq!(code(bob.import_state(&good)), ErrorCode::IdentityMismatch);

        fresh.import_state(&good).expect("the intact state imports");
        assert_eq!(fresh.list_members(CONV), alice.list_members(CONV));
    }
}
