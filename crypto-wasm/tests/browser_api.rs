//! Browser-only tests of the exported JS API (`CryptoEngine`): real
//! Promises, real `Uint8Array`s, structured `{ code, message }` errors and
//! the `crypto.getRandomValues` backend. Run with
//! `wasm-pack test --headless --chrome`.

#![cfg(target_arch = "wasm32")]

use chatlyy_crypto_wasm::wasm::{
    cert_signature_extension_type_constant, ciphersuite_constant, CryptoEngine,
};
use ed25519_dalek::{Signer as _, SigningKey};
use js_sys::{Array, Object, Promise, Reflect, Uint8Array};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_browser);

const NOW: &str = "2026-12-28T14:25:00.000Z";

fn hex(bytes: &[u8]) -> String {
    chatlyy_crypto_wasm::cert::hex_encode(bytes)
}

fn master(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn s(value: &str) -> JsValue {
    JsValue::from_str(value)
}

fn get(object: &JsValue, key: &str) -> JsValue {
    Reflect::get(object, &s(key)).expect("property readable")
}

fn bytes(value: &JsValue) -> Vec<u8> {
    value
        .dyn_ref::<Uint8Array>()
        .unwrap_or_else(|| panic!("expected a Uint8Array, got {value:?}"))
        .to_vec()
}

fn u8a(data: &[u8]) -> JsValue {
    Uint8Array::from(data).into()
}

fn keys(object: &JsValue) -> Vec<String> {
    let mut keys: Vec<String> = Object::keys(object.unchecked_ref::<Object>())
        .iter()
        .map(|k| k.as_string().expect("string key"))
        .collect();
    keys.sort();
    keys
}

async fn ok(promise: Promise) -> JsValue {
    JsFuture::from(promise)
        .await
        .unwrap_or_else(|e| panic!("promise rejected: {e:?}"))
}

/// Await a rejection and return its structured `(code, message)`.
async fn rejected(promise: Promise) -> (String, String) {
    let error = JsFuture::from(promise)
        .await
        .expect_err("promise should have rejected");
    assert!(
        error.is_instance_of::<js_sys::Error>(),
        "rejections are Error objects"
    );
    assert_eq!(
        get(&error, "name").as_string().as_deref(),
        Some("ChatlyyCryptoError")
    );
    let code = get(&error, "code")
        .as_string()
        .expect("error.code is a string");
    let message = get(&error, "message")
        .as_string()
        .expect("error.message is a string");
    assert!(!message.is_empty());
    (code, message)
}

fn trusted(entries: &[(&str, &SigningKey)]) -> JsValue {
    let array = Array::new();
    for (uid, key) in entries {
        let entry = Object::new();
        Reflect::set(&entry, &s("uid"), &s(uid)).expect("set");
        Reflect::set(
            &entry,
            &s("masterPublicKeyHex"),
            &s(&hex(&key.verifying_key().to_bytes())),
        )
        .expect("set");
        array.push(&entry);
    }
    array.into()
}

/// Flow A through the JS API.
async fn onboard(uid: &str, device_id: &str, key: &SigningKey, trust: &JsValue) -> CryptoEngine {
    let engine = CryptoEngine::new();
    engine
        .set_trusted_master_keys(trust.clone())
        .expect("trusted keys");
    let prepared = ok(engine.prepare_device(s(uid), s(device_id), s(NOW))).await;
    let signature = key
        .sign(&bytes(&get(&prepared, "signingPayload")))
        .to_bytes();
    ok(engine.finalize_device(u8a(&signature))).await;
    engine
}

async fn key_packages(engine: &CryptoEngine, n: f64) -> Array {
    ok(engine.generate_key_packages(n)).await.unchecked_into()
}

#[wasm_bindgen_test]
fn constants_are_exposed() {
    let engine = CryptoEngine::new();
    assert_eq!(
        engine.ciphersuite(),
        "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519"
    );
    assert_eq!(engine.cert_signature_extension_type(), 0xF001);
    assert_eq!(
        ciphersuite_constant(),
        "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519"
    );
    assert_eq!(cert_signature_extension_type_constant(), 0xF001);
}

#[wasm_bindgen_test]
async fn randomness_comes_from_crypto_get_random_values() {
    // Wrap crypto.getRandomValues with a byte counter.
    js_sys::eval(
        "(() => {
            const original = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
            globalThis.__chatlyyRngBytes = 0;
            globalThis.crypto.getRandomValues = (array) => {
                globalThis.__chatlyyRngBytes += array.length;
                return original(array);
            };
        })()",
    )
    .expect("install counter");
    let counter = || {
        js_sys::eval("globalThis.__chatlyyRngBytes")
            .expect("read counter")
            .as_f64()
            .expect("number")
    };

    let before = counter();
    let alice = master(1);
    let engine = onboard(
        "alice",
        "alice-phone",
        &alice,
        &trusted(&[("alice", &alice)]),
    )
    .await;
    let after_onboarding = counter();
    assert!(
        after_onboarding >= before + 32.0,
        "creating an engine must draw at least 32 bytes from crypto.getRandomValues \
         (before {before}, after {after_onboarding})"
    );

    // Keys and KeyPackages are non-zero and unique.
    let list = key_packages(&engine, 20.0).await;
    let mut seen = std::collections::HashSet::new();
    for kp in list.iter() {
        let kp = bytes(&kp);
        assert!(kp.iter().any(|b| *b != 0));
        assert!(seen.insert(kp), "KeyPackage repeated");
    }
    let mut device_keys = std::collections::HashSet::new();
    for i in 0..8 {
        let engine = CryptoEngine::new();
        engine
            .set_trusted_master_keys(trusted(&[("alice", &alice)]))
            .expect("trusted keys");
        let prepared = ok(engine.prepare_device(s("alice"), s(&format!("d{i}")), s(NOW))).await;
        let key = get(&prepared, "devicePublicKeyHex")
            .as_string()
            .expect("hex");
        assert_ne!(key, "0".repeat(64));
        assert!(device_keys.insert(key), "device key repeated");
    }
    assert!(
        counter() >= after_onboarding + 8.0 * 32.0,
        "each engine seeds itself"
    );
}

#[wasm_bindgen_test]
async fn provisioning_results_have_the_documented_shape_and_no_private_key() {
    let alice = master(1);
    let engine = CryptoEngine::new();
    engine
        .set_trusted_master_keys(trusted(&[("alice", &alice)]))
        .expect("trusted keys");

    let prepared = ok(engine.prepare_device(s("alice"), s("alice-phone"), s(NOW))).await;
    assert_eq!(
        keys(&prepared),
        vec![
            "canonicalCertJson",
            "createdAt",
            "deviceId",
            "devicePublicKeyHex",
            "signingPayload",
            "uid"
        ]
    );
    let json = get(&prepared, "canonicalCertJson")
        .as_string()
        .expect("json");
    let key_hex = get(&prepared, "devicePublicKeyHex")
        .as_string()
        .expect("hex");
    assert_eq!(
        json,
        format!("{{\"uid\":\"alice\",\"deviceId\":\"alice-phone\",\"devicePublicKeyHex\":\"{key_hex}\",\"createdAt\":\"{NOW}\"}}")
    );
    // The canonical JSON is exactly what JSON.stringify produces in JS.
    let stringified = js_sys::JSON::stringify(&js_sys::JSON::parse(&json).expect("valid JSON"))
        .expect("stringify")
        .as_string()
        .expect("string");
    assert_eq!(stringified, json);
    let payload = bytes(&get(&prepared, "signingPayload"));
    assert_eq!(
        payload,
        format!("chatlyy.device-cert.v1\n{json}").into_bytes()
    );

    // Bad signatures reject with a structured error.
    let (code, _) = rejected(engine.finalize_device(u8a(&[0u8; 64]))).await;
    assert_eq!(code, "INVALID_MASTER_SIGNATURE");
    let (code, _) = rejected(engine.finalize_device(u8a(&[0u8; 63]))).await;
    assert_eq!(code, "INVALID_MASTER_SIGNATURE");
    let (code, _) = rejected(engine.finalize_device(u8a(&[0u8; 100_000]))).await;
    assert_eq!(code, "INVALID_MASTER_SIGNATURE");
    let (code, _) = rejected(engine.finalize_device(s("not bytes"))).await;
    assert_eq!(code, "INVALID_INPUT");
    let (code, _) = rejected(engine.generate_key_packages(1.0)).await;
    assert_eq!(code, "DEVICE_NOT_READY");

    let info = ok(engine.finalize_device(u8a(&alice.sign(&payload).to_bytes()))).await;
    assert_eq!(
        keys(&info),
        vec!["deviceId", "devicePublicKey", "signaturePublicKey"]
    );
    assert_eq!(
        get(&info, "deviceId").as_string().as_deref(),
        Some("alice-phone")
    );
    assert_eq!(hex(&bytes(&get(&info, "devicePublicKey"))), key_hex);
    assert_eq!(
        bytes(&get(&info, "signaturePublicKey")),
        bytes(&get(&info, "devicePublicKey"))
    );

    // The class exposes no way to read the private key.
    let prototype = js_sys::Object::get_prototype_of(&JsValue::from(engine));
    let names: Vec<String> = Object::get_own_property_names(&prototype)
        .iter()
        .filter_map(|n| n.as_string())
        .collect();
    for name in &names {
        let lower = name.to_lowercase();
        assert!(
            !lower.contains("private") && !lower.contains("secret") && !lower.contains("seed"),
            "unexpected method {name}"
        );
    }
    for expected in [
        "setTrustedMasterKeys",
        "prepareDevice",
        "finalizeDevice",
        "exportDeviceIdentityState",
        "importDeviceIdentityState",
        "generateKeyPackages",
        "createGroup",
        "addMembers",
        "removeMembers",
        "hasPendingCommit",
        "mergePendingCommit",
        "clearPendingCommit",
        "joinFromWelcome",
        "encrypt",
        "process",
        "listMembers",
        "exportState",
        "importState",
    ] {
        assert!(
            names.iter().any(|n| n == expected),
            "missing method {expected}"
        );
    }
}

#[wasm_bindgen_test]
async fn full_lifecycle_through_the_js_api() {
    let alice_m = master(1);
    let bob_m = master(2);
    let trust = trusted(&[("alice", &alice_m), ("bob", &bob_m)]);
    let alice = onboard("alice", "alice-phone", &alice_m, &trust).await;
    let bob = onboard("bob", "bob-phone", &bob_m, &trust).await;
    let bob2 = onboard("bob", "bob-laptop", &bob_m, &trust).await;
    let conv = "conv-browser";

    // Flow A step 6: 100 one-time + 1 last-resort.
    let bob_kps = key_packages(&bob, 101.0).await;
    assert_eq!(bob_kps.length(), 101);
    assert!(bob_kps.iter().all(|kp| kp.is_instance_of::<Uint8Array>()));

    // Flow B.
    assert!(ok(alice.create_group(s(conv))).await.is_undefined());
    let (code, _) = rejected(alice.create_group(s(conv))).await;
    assert_eq!(code, "GROUP_EXISTS");
    let to_add = Array::of2(&bob_kps.get(0), &key_packages(&bob2, 1.0).await.get(0));
    let added = ok(alice.add_members(s(conv), to_add.into())).await;
    assert_eq!(keys(&added), vec!["commit", "welcome"]);
    assert_eq!(
        ok(alice.has_pending_commit(s(conv))).await.as_bool(),
        Some(true)
    );
    let pending = ok(alice.pending_commit(s(conv))).await;
    assert_eq!(
        bytes(&get(&pending, "commit")),
        bytes(&get(&added, "commit"))
    );
    assert_eq!(get(&pending, "baseEpoch").as_f64(), Some(0.0));

    // Persist-before-send, then reload Alice into a brand new engine (Flow E).
    let identity = ok(alice.export_device_identity_state()).await;
    let state = ok(alice.export_state(s(conv))).await;
    drop(alice);
    let alice = CryptoEngine::new();
    alice
        .set_trusted_master_keys(trust.clone())
        .expect("trusted keys");
    assert!(ok(alice.import_device_identity_state(identity))
        .await
        .is_undefined());
    assert!(ok(alice.import_state(state.clone())).await.is_undefined());
    assert_eq!(
        ok(alice.has_pending_commit(s(conv))).await.as_bool(),
        Some(true)
    );
    assert!(ok(alice.merge_pending_commit(s(conv))).await.is_undefined());
    assert_eq!(
        ok(alice.has_pending_commit(s(conv))).await.as_bool(),
        Some(false)
    );
    assert!(ok(alice.pending_commit(s(conv))).await.is_null());

    // Flow C.
    let welcome = get(&added, "welcome");
    for joiner in [&bob, &bob2] {
        let joined = ok(joiner.join_from_welcome(welcome.clone())).await;
        assert_eq!(keys(&joined), vec!["convId"]);
        assert_eq!(get(&joined, "convId").as_string().as_deref(), Some(conv));
    }
    let members: Array = ok(bob.list_members(s(conv))).await.unchecked_into();
    assert_eq!(members.length(), 3);
    let first = members.get(0);
    assert_eq!(
        keys(&first),
        vec!["deviceId", "leafIndex", "signaturePublicKey", "uid"]
    );
    assert_eq!(get(&first, "uid").as_string().as_deref(), Some("alice"));
    assert_eq!(get(&first, "leafIndex").as_f64(), Some(0.0));
    assert_eq!(bytes(&get(&first, "signaturePublicKey")).len(), 32);

    // Flow D.
    let ct = ok(alice.encrypt(s(conv), u8a(b"hello browser"))).await;
    assert!(ct.is_instance_of::<Uint8Array>());
    for receiver in [&bob, &bob2] {
        let message = ok(receiver.process(s(conv), ct.clone())).await;
        assert_eq!(
            keys(&message),
            vec!["epoch", "kind", "plaintext", "senderDeviceId", "senderUid"]
        );
        assert_eq!(
            get(&message, "kind").as_string().as_deref(),
            Some("application")
        );
        assert_eq!(
            get(&message, "senderUid").as_string().as_deref(),
            Some("alice")
        );
        assert_eq!(
            get(&message, "senderDeviceId").as_string().as_deref(),
            Some("alice-phone")
        );
        assert_eq!(get(&message, "epoch").as_f64(), Some(1.0));
        assert_eq!(bytes(&get(&message, "plaintext")), b"hello browser");
    }
    let own = ok(alice.process(s(conv), ct.clone())).await;
    assert_eq!(get(&own, "kind").as_string().as_deref(), Some("ignored"));
    assert!(get(&own, "reason").is_string());
    // Replay.
    let (code, _) = rejected(bob.process(s(conv), ct.clone())).await;
    assert_eq!(code, "DECRYPTION_FAILED");

    // Flow F.
    let removal = ok(alice.remove_members(s(conv), Array::of1(&s("bob-laptop")).into())).await;
    assert_eq!(keys(&removal), vec!["commit"]);
    ok(alice.merge_pending_commit(s(conv))).await;
    let commit = ok(bob.process(s(conv), get(&removal, "commit"))).await;
    assert_eq!(
        keys(&commit),
        vec!["addedDeviceIds", "epoch", "kind", "removedDeviceIds"]
    );
    assert_eq!(get(&commit, "kind").as_string().as_deref(), Some("commit"));
    assert_eq!(get(&commit, "epoch").as_f64(), Some(2.0));
    let removed: Array = get(&commit, "removedDeviceIds").unchecked_into();
    assert_eq!(removed.get(0).as_string().as_deref(), Some("bob-laptop"));
    assert_eq!(
        get(&commit, "addedDeviceIds")
            .unchecked_into::<Array>()
            .length(),
        0
    );

    let next = ok(alice.encrypt(s(conv), u8a(b"after removal"))).await;
    let message = ok(bob.process(s(conv), next.clone())).await;
    assert_eq!(bytes(&get(&message, "plaintext")), b"after removal");
    let (code, _) = rejected(bob2.process(s(conv), next)).await;
    assert_eq!(code, "DECRYPTION_FAILED");

    // selfUpdate (key rotation) is reported as a commit with no membership change.
    let update = ok(bob.self_update(s(conv))).await;
    ok(bob.merge_pending_commit(s(conv))).await;
    let commit = ok(alice.process(s(conv), get(&update, "commit"))).await;
    assert_eq!(get(&commit, "epoch").as_f64(), Some(3.0));
}

#[wasm_bindgen_test]
async fn bad_arguments_reject_with_structured_errors() {
    let alice = master(1);
    let trust = trusted(&[("alice", &alice)]);
    let engine = onboard("alice", "alice-phone", &alice, &trust).await;
    ok(engine.create_group(s("c"))).await;

    // Wrong JS types.
    for promise in [
        engine.create_group(JsValue::from_f64(1.0)),
        engine.create_group(JsValue::NULL),
        engine.encrypt(s("c"), s("text instead of bytes")),
        engine.encrypt(s("c"), Array::of1(&JsValue::from_f64(1.0)).into()),
        engine.encrypt(JsValue::UNDEFINED, u8a(b"x")),
        engine.process(s("c"), JsValue::NULL),
        engine.add_members(s("c"), s("not an array")),
        engine.add_members(s("c"), Array::of1(&s("not bytes")).into()),
        engine.remove_members(s("c"), Array::of1(&JsValue::from_f64(3.0)).into()),
        engine.join_from_welcome(Object::new().into()),
        engine.import_state(JsValue::from_f64(5.0)),
        engine.import_device_identity_state(s("x")),
        engine.prepare_device(JsValue::NULL, s("d"), s(NOW)),
        engine.generate_key_packages(1.5),
        engine.generate_key_packages(-1.0),
        engine.generate_key_packages(f64::NAN),
    ] {
        let (code, _) = rejected(promise).await;
        assert_eq!(code, "INVALID_INPUT");
    }

    // Oversized inputs are refused from their length alone.
    let limits = [
        engine.encrypt(s("c"), Uint8Array::new_with_length(256 * 1024 + 1).into()),
        engine.process(
            s("c"),
            Uint8Array::new_with_length(2 * 1024 * 1024 + 1).into(),
        ),
        engine.join_from_welcome(Uint8Array::new_with_length(8 * 1024 * 1024 + 1).into()),
        engine
            .import_device_identity_state(Uint8Array::new_with_length(16 * 1024 * 1024 + 1).into()),
        engine.import_state(Uint8Array::new_with_length(64 * 1024 * 1024 + 1).into()),
        engine.add_members(
            s("c"),
            Array::of1(&Uint8Array::new_with_length(8 * 1024 + 1)).into(),
        ),
        engine.create_group(s(&"c".repeat(257))),
        engine.prepare_device(s(&"u".repeat(129)), s("d"), s(NOW)),
        engine.generate_key_packages(513.0),
        engine.generate_key_packages(1e12),
    ];
    for promise in limits {
        let (code, _) = rejected(promise).await;
        assert_eq!(code, "INPUT_TOO_LARGE");
    }

    // Garbage bytes.
    let (code, _) = rejected(engine.process(s("c"), u8a(&[1, 2, 3, 4]))).await;
    assert_eq!(code, "INVALID_MESSAGE");
    let (code, _) = rejected(engine.join_from_welcome(u8a(&[9; 300]))).await;
    assert_eq!(code, "INVALID_WELCOME");
    let (code, _) = rejected(engine.import_state(u8a(&[0; 100]))).await;
    assert_eq!(code, "STATE_BAD_MAGIC");
    let (code, _) = rejected(engine.process(s("nope"), u8a(&[1]))).await;
    assert_eq!(code, "GROUP_NOT_FOUND");
    let (code, _) = rejected(engine.merge_pending_commit(s("c"))).await;
    assert_eq!(code, "NO_PENDING_COMMIT");

    // setTrustedMasterKeys throws synchronously with the same error shape.
    for bad in [
        s("nope"),
        Array::of1(&s("nope")).into(),
        Array::of1(&Object::new()).into(),
        trusted(&[("", &alice)]),
    ] {
        let error = engine.set_trusted_master_keys(bad).expect_err("must throw");
        assert!(error.is_instance_of::<js_sys::Error>());
        assert!(get(&error, "code").is_string());
        assert!(get(&error, "message").is_string());
    }
    let entry = Object::new();
    Reflect::set(&entry, &s("uid"), &s("bob")).expect("set");
    Reflect::set(&entry, &s("masterPublicKeyHex"), &s(&"zz".repeat(32))).expect("set");
    let error = engine
        .set_trusted_master_keys(Array::of1(&entry).into())
        .expect_err("must throw");
    assert_eq!(
        get(&error, "code").as_string().as_deref(),
        Some("INVALID_MASTER_KEY")
    );

    // The engine still works after all of that.
    let ct = ok(engine.encrypt(s("c"), u8a(b"fine"))).await;
    assert!(bytes(&ct).len() > 4);
}
