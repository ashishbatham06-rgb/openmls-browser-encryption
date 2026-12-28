//! JS / TS API (`wasm-bindgen`). Compiled only for `wasm32`.
//!
//! Every method that the public API declares as `Promise<...>` returns a real
//! `Promise`: it resolves with the result or rejects with an `Error` that
//! carries `{ code: string, message: string }`. The work itself is
//! synchronous (OpenMLS' default synchronous storage mode) and is meant to
//! run inside one dedicated Web Worker.
//!
//! Sizes of strings and `Uint8Array`s are checked on the JS handle *before*
//! their contents are copied into WASM memory.

use std::cell::RefCell;

use js_sys::{Array, Error as JsError, JsString, Object, Promise, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;

use crate::cert::CERT_SIG_EXT_TYPE;
use crate::engine::{Engine, Processed, CIPHERSUITE_NAME};
use crate::error::{CryptoError, ErrorCode, Result};
use crate::limits;

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &'static str = r#"
export type TrustedMasterKey = { uid: string; masterPublicKeyHex: string };
export type PreparedDevice = {
  uid: string;
  deviceId: string;
  devicePublicKeyHex: string;
  createdAt: string;
  canonicalCertJson: string;
  signingPayload: Uint8Array;
};
export type DevicePublicInfo = {
  deviceId: string;
  devicePublicKey: Uint8Array;
  signaturePublicKey: Uint8Array;
};
export type MemberInfo = {
  uid: string;
  deviceId: string;
  signaturePublicKey: Uint8Array;
  leafIndex: number;
};
export type ProcessedMessage =
  | { kind: "application"; senderUid: string; senderDeviceId: string; epoch: number; plaintext: Uint8Array }
  | { kind: "commit"; epoch: number; addedDeviceIds: string[]; removedDeviceIds: string[] }
  | { kind: "ignored"; reason: string };
export type PendingCommit = { baseEpoch: number; commit: Uint8Array; welcome: Uint8Array | null };
/** Shape of every rejection / thrown error. */
export type ChatlyyCryptoError = Error & { code: string; message: string };
"#;

/// The only allowed ciphersuite, by its RFC 9420 name.
#[wasm_bindgen(js_name = ciphersuite)]
pub fn ciphersuite_constant() -> String {
    CIPHERSUITE_NAME.to_owned()
}

/// The private-use LeafNode extension type carrying the master signature.
#[wasm_bindgen(js_name = certSignatureExtensionType)]
pub fn cert_signature_extension_type_constant() -> u16 {
    CERT_SIG_EXT_TYPE
}

/// The Chatlyy MLS engine. Create exactly one per dedicated Web Worker.
#[wasm_bindgen]
pub struct CryptoEngine {
    inner: RefCell<Engine>,
}

fn js_error(e: &CryptoError) -> JsValue {
    let error = JsError::new(&e.message);
    error.set_name("ChatlyyCryptoError");
    let _ = Reflect::set(
        &error,
        &JsValue::from_str("code"),
        &JsValue::from_str(e.code.as_str()),
    );
    error.into()
}

fn invalid(message: String) -> CryptoError {
    CryptoError::new(ErrorCode::InvalidInput, message)
}

fn too_large(name: &str) -> CryptoError {
    CryptoError::new(
        ErrorCode::InputTooLarge,
        format!("{name} exceeds its size limit"),
    )
}

/// Read a JS string, bounding its length before it is copied into WASM.
fn string_arg(value: &JsValue, name: &str, max_bytes: usize) -> Result<String> {
    let Some(js_string) = value.dyn_ref::<JsString>() else {
        return Err(invalid(format!("{name} must be a string")));
    };
    // `length` counts UTF-16 code units; each needs at least one UTF-8 byte.
    if js_string.length() as usize > max_bytes {
        return Err(too_large(name));
    }
    value
        .as_string()
        .ok_or_else(|| invalid(format!("{name} must be a well-formed string")))
}

/// Read a `Uint8Array`, bounding its length before it is copied into WASM.
fn bytes_arg(value: &JsValue, name: &str, max_bytes: usize) -> Result<Vec<u8>> {
    let Some(array) = value.dyn_ref::<Uint8Array>() else {
        return Err(invalid(format!("{name} must be a Uint8Array")));
    };
    if array.length() as usize > max_bytes {
        return Err(too_large(name));
    }
    Ok(array.to_vec())
}

/// Read a JS array, bounding its length.
fn array_arg(value: &JsValue, name: &str, max_len: usize) -> Result<Array> {
    if !Array::is_array(value) {
        return Err(invalid(format!("{name} must be an array")));
    }
    let array: Array = value.clone().unchecked_into();
    if array.length() as usize > max_len {
        return Err(too_large(name));
    }
    Ok(array)
}

fn bytes_js(bytes: &[u8]) -> JsValue {
    Uint8Array::from(bytes).into()
}

fn object(fields: &[(&str, JsValue)]) -> JsValue {
    let object = Object::new();
    for (key, value) in fields {
        let _ = Reflect::set(&object, &JsValue::from_str(key), value);
    }
    object.into()
}

fn strings_js(values: &[String]) -> JsValue {
    let array = Array::new();
    for value in values {
        array.push(&JsValue::from_str(value));
    }
    array.into()
}

/// Epochs are exposed as JS numbers; MLS epochs stay far below 2^53.
fn epoch_js(epoch: u64) -> JsValue {
    JsValue::from_f64(epoch as f64)
}

impl CryptoEngine {
    /// Run `f` against the engine and convert the outcome into a Promise.
    fn run<T>(
        &self,
        f: impl FnOnce(&mut Engine) -> Result<T>,
        to_js: impl FnOnce(T) -> JsValue,
    ) -> Promise {
        let outcome = match self.inner.try_borrow_mut() {
            Ok(mut engine) => f(&mut engine),
            Err(_) => Err(CryptoError::new(
                ErrorCode::EngineBusy,
                "the engine is already executing a call",
            )),
        };
        match outcome {
            Ok(value) => Promise::resolve(&to_js(value)),
            Err(e) => Promise::reject(&js_error(&e)),
        }
    }
}

#[wasm_bindgen]
impl CryptoEngine {
    /// Create an engine. Randomness comes from `crypto.getRandomValues`.
    #[wasm_bindgen(constructor)]
    pub fn new() -> CryptoEngine {
        CryptoEngine {
            inner: RefCell::new(Engine::new()),
        }
    }

    /// `"MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519"`
    #[wasm_bindgen(getter)]
    pub fn ciphersuite(&self) -> String {
        CIPHERSUITE_NAME.to_owned()
    }

    /// `0xF001`
    #[wasm_bindgen(getter, js_name = certSignatureExtensionType)]
    pub fn cert_signature_extension_type(&self) -> u16 {
        CERT_SIG_EXT_TYPE
    }

    /// Replace the pinned `uid -> master public key` set. Throws a
    /// `ChatlyyCryptoError` on malformed input and keeps the previous set.
    #[wasm_bindgen(js_name = setTrustedMasterKeys)]
    pub fn set_trusted_master_keys(
        &self,
        #[wasm_bindgen(unchecked_param_type = "TrustedMasterKey[]")] entries: JsValue,
    ) -> core::result::Result<(), JsValue> {
        let run = || -> Result<()> {
            let array = array_arg(&entries, "entries", limits::MAX_TRUSTED_KEYS)?;
            let mut parsed = Vec::with_capacity(array.length() as usize);
            for entry in array.iter() {
                if !entry.is_object() {
                    return Err(invalid("each entry must be an object".to_owned()));
                }
                let field = |key: &str, max: usize| -> Result<String> {
                    let value = Reflect::get(&entry, &JsValue::from_str(key))
                        .map_err(|_| invalid(format!("entry.{key} is not readable")))?;
                    string_arg(&value, key, max)
                };
                parsed.push((
                    field("uid", limits::MAX_UID_BYTES)?,
                    field("masterPublicKeyHex", 64)?,
                ));
            }
            let mut engine = self.inner.try_borrow_mut().map_err(|_| {
                CryptoError::new(
                    ErrorCode::EngineBusy,
                    "the engine is already executing a call",
                )
            })?;
            engine.set_trusted_master_keys(&parsed)
        };
        run().map_err(|e| js_error(&e))
    }

    /// Step 1 of provisioning. The device private key never leaves WASM.
    #[wasm_bindgen(js_name = prepareDevice, unchecked_return_type = "Promise<PreparedDevice>")]
    pub fn prepare_device(
        &self,
        #[wasm_bindgen(unchecked_param_type = "string")] uid: JsValue,
        #[wasm_bindgen(js_name = deviceId, unchecked_param_type = "string")] device_id: JsValue,
        #[wasm_bindgen(js_name = createdAt, unchecked_param_type = "string")] created_at: JsValue,
    ) -> Promise {
        self.run(
            |engine| {
                let uid = string_arg(&uid, "uid", limits::MAX_UID_BYTES)?;
                let device_id = string_arg(&device_id, "deviceId", limits::MAX_DEVICE_ID_BYTES)?;
                let created_at =
                    string_arg(&created_at, "createdAt", limits::MAX_CREATED_AT_BYTES)?;
                engine.prepare_device(&uid, &device_id, &created_at)
            },
            |p| {
                object(&[
                    ("uid", JsValue::from_str(&p.uid)),
                    ("deviceId", JsValue::from_str(&p.device_id)),
                    (
                        "devicePublicKeyHex",
                        JsValue::from_str(&p.device_public_key_hex),
                    ),
                    ("createdAt", JsValue::from_str(&p.created_at)),
                    (
                        "canonicalCertJson",
                        JsValue::from_str(&p.canonical_cert_json),
                    ),
                    ("signingPayload", bytes_js(&p.signing_payload)),
                ])
            },
        )
    }

    /// Step 2 of provisioning: verify the raw 64-byte master signature and
    /// activate the device.
    #[wasm_bindgen(js_name = finalizeDevice, unchecked_return_type = "Promise<DevicePublicInfo>")]
    pub fn finalize_device(
        &self,
        #[wasm_bindgen(js_name = masterSignature, unchecked_param_type = "Uint8Array")]
        master_signature: JsValue,
    ) -> Promise {
        self.run(
            |engine| {
                let signature =
                    bytes_arg(&master_signature, "masterSignature", 64).map_err(|e| {
                        match e.code {
                            ErrorCode::InputTooLarge => CryptoError::new(
                                ErrorCode::InvalidMasterSignature,
                                "masterSignature must be exactly 64 bytes",
                            ),
                            _ => e,
                        }
                    })?;
                engine.finalize_device(&signature)
            },
            |info| {
                object(&[
                    ("deviceId", JsValue::from_str(&info.device_id)),
                    ("devicePublicKey", bytes_js(&info.device_public_key)),
                    ("signaturePublicKey", bytes_js(&info.signature_public_key)),
                ])
            },
        )
    }

    /// Export the device identity (contains private keys: encrypt it).
    #[wasm_bindgen(js_name = exportDeviceIdentityState, unchecked_return_type = "Promise<Uint8Array>")]
    pub fn export_device_identity_state(&self) -> Promise {
        self.run(
            |engine| engine.export_device_identity_state(),
            |bytes| bytes_js(&bytes),
        )
    }

    /// Import a device identity. Fails closed on bad header/version/hash.
    #[wasm_bindgen(js_name = importDeviceIdentityState, unchecked_return_type = "Promise<void>")]
    pub fn import_device_identity_state(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Uint8Array")] state: JsValue,
    ) -> Promise {
        self.run(
            |engine| {
                let state = bytes_arg(&state, "state", limits::MAX_IDENTITY_STATE_BYTES)?;
                engine.import_device_identity_state(&state)
            },
            |()| JsValue::UNDEFINED,
        )
    }

    /// Generate `n` KeyPackages; the final one is the last-resort KeyPackage.
    #[wasm_bindgen(js_name = generateKeyPackages, unchecked_return_type = "Promise<Uint8Array[]>")]
    pub fn generate_key_packages(&self, n: f64) -> Promise {
        self.run(
            |engine| {
                if !n.is_finite() || n.fract() != 0.0 || n < 0.0 {
                    return Err(invalid("n must be a non-negative integer".to_owned()));
                }
                if n > limits::MAX_KEY_PACKAGES_PER_CALL as f64 {
                    return Err(too_large("n"));
                }
                engine.generate_key_packages(n as usize)
            },
            |key_packages| {
                let array = Array::new();
                for kp in &key_packages {
                    array.push(&bytes_js(kp));
                }
                array.into()
            },
        )
    }

    /// Create a new group for `convId`.
    #[wasm_bindgen(js_name = createGroup, unchecked_return_type = "Promise<void>")]
    pub fn create_group(
        &self,
        #[wasm_bindgen(js_name = convId, unchecked_param_type = "string")] conv_id: JsValue,
    ) -> Promise {
        self.run(
            |engine| {
                let conv_id = string_arg(&conv_id, "convId", limits::MAX_CONV_ID_BYTES)?;
                engine.create_group(&conv_id)
            },
            |()| JsValue::UNDEFINED,
        )
    }

    /// Gate 1 + stage an Add commit. The commit stays staged (not merged).
    #[wasm_bindgen(
        js_name = addMembers,
        unchecked_return_type = "Promise<{ commit: Uint8Array; welcome: Uint8Array }>"
    )]
    pub fn add_members(
        &self,
        #[wasm_bindgen(js_name = convId, unchecked_param_type = "string")] conv_id: JsValue,
        #[wasm_bindgen(js_name = keyPackages, unchecked_param_type = "Uint8Array[]")]
        key_packages: JsValue,
    ) -> Promise {
        self.run(
            |engine| {
                let conv_id = string_arg(&conv_id, "convId", limits::MAX_CONV_ID_BYTES)?;
                let array = array_arg(&key_packages, "keyPackages", limits::MAX_ADD_MEMBERS)?;
                let mut parsed = Vec::with_capacity(array.length() as usize);
                for value in array.iter() {
                    parsed.push(bytes_arg(
                        &value,
                        "keyPackage",
                        limits::MAX_KEY_PACKAGE_BYTES,
                    )?);
                }
                engine.add_members(&conv_id, &parsed)
            },
            |out| {
                object(&[
                    ("commit", bytes_js(&out.commit)),
                    ("welcome", bytes_js(&out.welcome)),
                ])
            },
        )
    }

    /// Stage a commit removing the given device ids.
    #[wasm_bindgen(js_name = removeMembers, unchecked_return_type = "Promise<{ commit: Uint8Array }>")]
    pub fn remove_members(
        &self,
        #[wasm_bindgen(js_name = convId, unchecked_param_type = "string")] conv_id: JsValue,
        #[wasm_bindgen(js_name = deviceIds, unchecked_param_type = "string[]")] device_ids: JsValue,
    ) -> Promise {
        self.run(
            |engine| {
                let conv_id = string_arg(&conv_id, "convId", limits::MAX_CONV_ID_BYTES)?;
                let array = array_arg(&device_ids, "deviceIds", limits::MAX_REMOVE_MEMBERS)?;
                let mut parsed = Vec::with_capacity(array.length() as usize);
                for value in array.iter() {
                    parsed.push(string_arg(&value, "deviceId", limits::MAX_DEVICE_ID_BYTES)?);
                }
                engine.remove_members(&conv_id, &parsed)
            },
            |commit| object(&[("commit", bytes_js(&commit))]),
        )
    }

    /// Stage a self-update commit (key rotation of this device's leaf).
    #[wasm_bindgen(js_name = selfUpdate, unchecked_return_type = "Promise<{ commit: Uint8Array }>")]
    pub fn self_update(
        &self,
        #[wasm_bindgen(js_name = convId, unchecked_param_type = "string")] conv_id: JsValue,
    ) -> Promise {
        self.run(
            |engine| {
                let conv_id = string_arg(&conv_id, "convId", limits::MAX_CONV_ID_BYTES)?;
                engine.self_update(&conv_id)
            },
            |commit| object(&[("commit", bytes_js(&commit))]),
        )
    }

    /// Whether a staged commit exists.
    #[wasm_bindgen(js_name = hasPendingCommit, unchecked_return_type = "Promise<boolean>")]
    pub fn has_pending_commit(
        &self,
        #[wasm_bindgen(js_name = convId, unchecked_param_type = "string")] conv_id: JsValue,
    ) -> Promise {
        self.run(
            |engine| {
                let conv_id = string_arg(&conv_id, "convId", limits::MAX_CONV_ID_BYTES)?;
                engine.has_pending_commit(&conv_id)
            },
            JsValue::from_bool,
        )
    }

    /// The staged commit's exact bytes (for resending after a reload).
    #[wasm_bindgen(js_name = pendingCommit, unchecked_return_type = "Promise<PendingCommit | null>")]
    pub fn pending_commit(
        &self,
        #[wasm_bindgen(js_name = convId, unchecked_param_type = "string")] conv_id: JsValue,
    ) -> Promise {
        self.run(
            |engine| {
                let conv_id = string_arg(&conv_id, "convId", limits::MAX_CONV_ID_BYTES)?;
                engine.pending_commit(&conv_id)
            },
            |pending| match pending {
                Some(p) => object(&[
                    ("baseEpoch", epoch_js(p.base_epoch)),
                    ("commit", bytes_js(&p.commit)),
                    (
                        "welcome",
                        p.welcome.as_deref().map_or(JsValue::NULL, bytes_js),
                    ),
                ]),
                None => JsValue::NULL,
            },
        )
    }

    /// Merge the staged commit after the server accepted it.
    #[wasm_bindgen(js_name = mergePendingCommit, unchecked_return_type = "Promise<void>")]
    pub fn merge_pending_commit(
        &self,
        #[wasm_bindgen(js_name = convId, unchecked_param_type = "string")] conv_id: JsValue,
    ) -> Promise {
        self.run(
            |engine| {
                let conv_id = string_arg(&conv_id, "convId", limits::MAX_CONV_ID_BYTES)?;
                engine.merge_pending_commit(&conv_id)
            },
            |()| JsValue::UNDEFINED,
        )
    }

    /// Discard the staged commit after the server rejected it.
    #[wasm_bindgen(js_name = clearPendingCommit, unchecked_return_type = "Promise<void>")]
    pub fn clear_pending_commit(
        &self,
        #[wasm_bindgen(js_name = convId, unchecked_param_type = "string")] conv_id: JsValue,
    ) -> Promise {
        self.run(
            |engine| {
                let conv_id = string_arg(&conv_id, "convId", limits::MAX_CONV_ID_BYTES)?;
                engine.clear_pending_commit(&conv_id)
            },
            |()| JsValue::UNDEFINED,
        )
    }

    /// Gate 2 + join a group from a Welcome.
    #[wasm_bindgen(js_name = joinFromWelcome, unchecked_return_type = "Promise<{ convId: string }>")]
    pub fn join_from_welcome(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Uint8Array")] welcome: JsValue,
    ) -> Promise {
        self.run(
            |engine| {
                let welcome = bytes_arg(&welcome, "welcome", limits::MAX_WELCOME_BYTES)?;
                engine.join_from_welcome(&welcome)
            },
            |conv_id| object(&[("convId", JsValue::from_str(&conv_id))]),
        )
    }

    /// Encrypt an application message.
    #[wasm_bindgen(unchecked_return_type = "Promise<Uint8Array>")]
    pub fn encrypt(
        &self,
        #[wasm_bindgen(js_name = convId, unchecked_param_type = "string")] conv_id: JsValue,
        #[wasm_bindgen(unchecked_param_type = "Uint8Array")] plaintext: JsValue,
    ) -> Promise {
        self.run(
            |engine| {
                let conv_id = string_arg(&conv_id, "convId", limits::MAX_CONV_ID_BYTES)?;
                let plaintext = zeroize::Zeroizing::new(bytes_arg(
                    &plaintext,
                    "plaintext",
                    limits::MAX_PLAINTEXT_BYTES,
                )?);
                engine.encrypt(&conv_id, &plaintext)
            },
            |bytes| bytes_js(&bytes),
        )
    }

    /// Gate 3 (commits) / gate 4 (application messages) + process a message.
    #[wasm_bindgen(unchecked_return_type = "Promise<ProcessedMessage>")]
    pub fn process(
        &self,
        #[wasm_bindgen(js_name = convId, unchecked_param_type = "string")] conv_id: JsValue,
        #[wasm_bindgen(unchecked_param_type = "Uint8Array")] msg: JsValue,
    ) -> Promise {
        self.run(
            |engine| {
                let conv_id = string_arg(&conv_id, "convId", limits::MAX_CONV_ID_BYTES)?;
                let msg = bytes_arg(&msg, "msg", limits::MAX_MESSAGE_BYTES)?;
                engine.process(&conv_id, &msg)
            },
            |processed| match processed {
                Processed::Application {
                    sender_uid,
                    sender_device_id,
                    epoch,
                    plaintext,
                } => {
                    let plaintext = zeroize::Zeroizing::new(plaintext);
                    object(&[
                        ("kind", JsValue::from_str("application")),
                        ("senderUid", JsValue::from_str(&sender_uid)),
                        ("senderDeviceId", JsValue::from_str(&sender_device_id)),
                        ("epoch", epoch_js(epoch)),
                        ("plaintext", bytes_js(&plaintext)),
                    ])
                }
                Processed::Commit {
                    epoch,
                    added_device_ids,
                    removed_device_ids,
                } => object(&[
                    ("kind", JsValue::from_str("commit")),
                    ("epoch", epoch_js(epoch)),
                    ("addedDeviceIds", strings_js(&added_device_ids)),
                    ("removedDeviceIds", strings_js(&removed_device_ids)),
                ]),
                Processed::Ignored { reason } => object(&[
                    ("kind", JsValue::from_str("ignored")),
                    ("reason", JsValue::from_str(&reason)),
                ]),
            },
        )
    }

    /// List the group members.
    #[wasm_bindgen(js_name = listMembers, unchecked_return_type = "Promise<MemberInfo[]>")]
    pub fn list_members(
        &self,
        #[wasm_bindgen(js_name = convId, unchecked_param_type = "string")] conv_id: JsValue,
    ) -> Promise {
        self.run(
            |engine| {
                let conv_id = string_arg(&conv_id, "convId", limits::MAX_CONV_ID_BYTES)?;
                engine.list_members(&conv_id)
            },
            |members| {
                let array = Array::new();
                for m in &members {
                    array.push(&object(&[
                        ("uid", JsValue::from_str(&m.uid)),
                        ("deviceId", JsValue::from_str(&m.device_id)),
                        ("signaturePublicKey", bytes_js(&m.signature_public_key)),
                        ("leafIndex", JsValue::from_f64(f64::from(m.leaf_index))),
                    ]));
                }
                array.into()
            },
        )
    }

    /// Export the full state of one group (contains secrets: encrypt it).
    #[wasm_bindgen(js_name = exportState, unchecked_return_type = "Promise<Uint8Array>")]
    pub fn export_state(
        &self,
        #[wasm_bindgen(js_name = convId, unchecked_param_type = "string")] conv_id: JsValue,
    ) -> Promise {
        self.run(
            |engine| {
                let conv_id = string_arg(&conv_id, "convId", limits::MAX_CONV_ID_BYTES)?;
                engine.export_state(&conv_id)
            },
            |bytes| bytes_js(&bytes),
        )
    }

    /// Import a group state. Fails closed on bad header/version/hash.
    #[wasm_bindgen(js_name = importState, unchecked_return_type = "Promise<void>")]
    pub fn import_state(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Uint8Array")] state: JsValue,
    ) -> Promise {
        self.run(
            |engine| {
                let state = bytes_arg(&state, "state", limits::MAX_GROUP_STATE_BYTES)?;
                engine.import_state(&state)
            },
            |()| JsValue::UNDEFINED,
        )
    }
}

impl Default for CryptoEngine {
    fn default() -> Self {
        Self::new()
    }
}
