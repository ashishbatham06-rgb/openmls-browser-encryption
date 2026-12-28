//! Requirement 5: three-device lifecycle
//! add -> encrypt -> decrypt -> remove -> removed device cannot decrypt.

mod common;

use chatlyy_crypto_wasm::{ErrorCode, Processed};
use common::*;

#[cfg(target_arch = "wasm32")]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

const CONV: &str = "conv-lifecycle";

dual_tests! {
    fn three_devices_add_encrypt_decrypt_remove() {
        let alice_m = Master::new("alice", 1);
        let bob_m = Master::new("bob", 2);
        let all = [&alice_m, &bob_m];

        let mut a1 = device(&alice_m, "alice-phone", &all);
        let mut b1 = device(&bob_m, "bob-phone", &all);
        let mut b2 = device(&bob_m, "bob-laptop", &all);

        // Flow B: create, add, merge only after the (simulated) server ack.
        a1.create_group(CONV).expect("createGroup");
        assert_eq!(a1.epoch(CONV), Ok(0));
        let kps = vec![one_key_package(&mut b1), one_key_package(&mut b2)];
        let added = a1.add_members(CONV, &kps).expect("addMembers");
        assert_eq!(a1.has_pending_commit(CONV), Ok(true));
        assert_eq!(a1.epoch(CONV), Ok(0), "commit must stay staged");
        a1.merge_pending_commit(CONV).expect("merge");
        assert_eq!(a1.has_pending_commit(CONV), Ok(false));
        assert_eq!(a1.epoch(CONV), Ok(1));

        // Flow C: both devices join through the same Welcome.
        assert_eq!(b1.join_from_welcome(&added.welcome).as_deref(), Ok(CONV));
        assert_eq!(b2.join_from_welcome(&added.welcome).as_deref(), Ok(CONV));

        let mut ids: Vec<(String, String, u32)> = b2
            .list_members(CONV)
            .expect("listMembers")
            .into_iter()
            .map(|m| (m.uid, m.device_id, m.leaf_index))
            .collect();
        ids.sort();
        assert_eq!(
            ids,
            vec![
                ("alice".to_owned(), "alice-phone".to_owned(), 0),
                ("bob".to_owned(), "bob-laptop".to_owned(), 2),
                ("bob".to_owned(), "bob-phone".to_owned(), 1),
            ]
        );
        assert_eq!(a1.list_members(CONV), b1.list_members(CONV));
        assert_eq!(a1.list_members(CONV), b2.list_members(CONV));

        // Flow D: everyone can talk to everyone.
        let ct = a1.encrypt(CONV, b"hello from alice").expect("encrypt");
        assert!(!ct.windows(16).any(|w| w == b"hello from alice"));
        for receiver in [&mut b1, &mut b2] {
            let (uid, dev, epoch, pt) =
                expect_application(receiver.process(CONV, &ct).expect("process"));
            assert_eq!((uid.as_str(), dev.as_str(), epoch), ("alice", "alice-phone", 1));
            assert_eq!(pt, b"hello from alice");
        }
        // A sender cannot decrypt its own ciphertext; it is reported as ignored.
        assert!(matches!(a1.process(CONV, &ct), Ok(Processed::Ignored { .. })));

        let ct = b2.encrypt(CONV, b"hello from the laptop").expect("encrypt");
        for receiver in [&mut a1, &mut b1] {
            let (uid, dev, _, pt) =
                expect_application(receiver.process(CONV, &ct).expect("process"));
            assert_eq!((uid.as_str(), dev.as_str()), ("bob", "bob-laptop"));
            assert_eq!(pt, b"hello from the laptop");
        }

        // Flow F: revoke bob-laptop.
        assert_eq!(
            code(a1.remove_members(CONV, &["nobody".to_owned()])),
            ErrorCode::MemberNotFound
        );
        let commit = a1
            .remove_members(CONV, &["bob-laptop".to_owned()])
            .expect("removeMembers");
        a1.merge_pending_commit(CONV).expect("merge");
        assert_eq!(a1.epoch(CONV), Ok(2));

        let (epoch, added_ids, removed_ids) =
            expect_commit(b1.process(CONV, &commit).expect("b1 processes removal"));
        assert_eq!((epoch, added_ids.len()), (2, 0));
        assert_eq!(removed_ids, vec!["bob-laptop".to_owned()]);
        assert_eq!(b1.list_members(CONV).map(|m| m.len()), Ok(2));

        // The remaining members keep talking in the new epoch.
        let next = a1.encrypt(CONV, b"after the removal").expect("encrypt");
        let (_, _, epoch, pt) = expect_application(b1.process(CONV, &next).expect("process"));
        assert_eq!((epoch, pt.as_slice()), (2, b"after the removal".as_slice()));

        // The removed device never saw the removal commit: it has no keys for
        // the new epoch.
        let mut stale = b2;
        assert_eq!(code(stale.process(CONV, &next)), ErrorCode::DecryptionFailed);

        // Even after it learns it was removed, it stays locked out.
        let (_, _, removed_ids) =
            expect_commit(stale.process(CONV, &commit).expect("evicted device sees removal"));
        assert_eq!(removed_ids, vec!["bob-laptop".to_owned()]);
        assert_eq!(code(stale.process(CONV, &next)), ErrorCode::GroupInactive);
        assert_eq!(code(stale.encrypt(CONV, b"still here?")), ErrorCode::GroupInactive);

        // A revoked device can be re-admitted later with a fresh KeyPackage.
        let kp = one_key_package(&mut stale);
        let readd = a1.add_members(CONV, &[kp]).expect("re-add");
        a1.merge_pending_commit(CONV).expect("merge");
        expect_commit(b1.process(CONV, &readd.commit).expect("b1 follows"));
        assert_eq!(stale.join_from_welcome(&readd.welcome).as_deref(), Ok(CONV));
        let ct = stale.encrypt(CONV, b"back again").expect("encrypt");
        let (_, dev, epoch, pt) = expect_application(a1.process(CONV, &ct).expect("process"));
        assert_eq!((dev.as_str(), epoch, pt.as_slice()), ("bob-laptop", 3, b"back again".as_slice()));
    }

    fn a_device_id_cannot_appear_twice_in_one_group() {
        // removeMembers addresses devices by deviceId, so a second leaf with
        // the same deviceId (certified under another uid) must never get in.
        let alice_m = Master::new("alice", 1);
        let bob_m = Master::new("bob", 2);
        let mallory_m = Master::new("mallory", 3);
        let all = [&alice_m, &bob_m, &mallory_m];
        let mut alice = device(&alice_m, "alice-phone", &all);
        let mut bob = device(&bob_m, "bob-phone", &all);
        let clone = Raw::certified(&mallory_m, "bob-phone");

        // Gate 1.
        alice.create_group(CONV).expect("create");
        add_and_join(&mut alice, &mut bob, CONV);
        assert_eq!(
            code(alice.add_members(CONV, &[clone.key_package()])),
            ErrorCode::DuplicateMember
        );
        let twin = Raw::certified(&mallory_m, "twin");
        let twin2 = Raw::certified(&alice_m, "twin");
        assert_eq!(
            code(alice.add_members(CONV, &[twin.key_package(), twin2.key_package()])),
            ErrorCode::DuplicateMember
        );

        // Gate 3: a raw member commits the duplicate.
        let mut oscar = Raw::certified(&mallory_m, "mallory-phone");
        let out = alice.add_members(CONV, &[oscar.key_package()]).expect("add");
        alice.merge_pending_commit(CONV).expect("merge");
        expect_commit(bob.process(CONV, &out.commit).expect("bob follows"));
        oscar.join(&out.welcome);
        let (commit, _) = oscar.add(&[clone.key_package()]);
        assert_eq!(code(bob.process(CONV, &commit)), ErrorCode::DuplicateMember);
        assert_eq!(bob.epoch(CONV), Ok(2), "commit was not merged");

        // Gate 2: the duplicate is already inside the group being joined.
        let mut carol = device(&alice_m, "alice-tablet", &all);
        let (_, welcome) = oscar.add(&[one_key_package(&mut carol)]);
        assert_eq!(code(carol.join_from_welcome(&welcome)), ErrorCode::DuplicateMember);
        assert_eq!(code(carol.list_members(CONV)), ErrorCode::GroupNotFound);
    }
}
