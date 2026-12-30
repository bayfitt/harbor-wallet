//! Android Keystore per-operation user authentication for wallet-password
//! actions. The wallet password is released only after OS authentication.
use super::*;
use crate::model::{
    Controller, biometric_callback_can_replace, biometric_callback_is_current, biometric_response,
    split_biometric_response,
};
use wallet_state::files;
const SIGNAL: &str = "Landroid/os/CancellationSignal;";
const CIPHER: &str = "Ljavax/crypto/Cipher;";
const PROVIDER: &str = "AndroidKeyStore";
const KEY_POLICY: &str = "Landroid/security/keystore/KeyGenParameterSpec$Builder;";
const PROMPT: &str = "Landroid/hardware/biometrics/BiometricPrompt$Builder;";
const AUTHENTICATORS: i32 = 0x800f; // BIOMETRIC_STRONG | DEVICE_CREDENTIAL
const GRANT: &str = "biometric.grant";
const WALLET_GRANT: &str = "biometric.wallet";
const VIEW_DOMAIN: &[u8] = harbor_net::scoped!("Harbor ", " view grant v1").as_bytes();
const WALLET_DOMAIN: &[u8] = harbor_net::scoped!("Harbor ", " wallet grant v1").as_bytes();
const GCM_IV_LEN: usize = 12;
const GCM_TAG_LEN: usize = 16;

const fn checked_add(left: usize, right: usize) -> usize {
    match left.checked_add(right) {
        Some(total) => total,
        None => panic!("Android wallet-grant size overflow"),
    }
}

const PASSWORD_GRANT_HEADER_LEN: usize =
    checked_add(checked_add(4, 32), std::mem::size_of::<u16>());
const MAX_PASSWORD_GRANT_LEN: usize = checked_add(
    PASSWORD_GRANT_HEADER_LEN,
    wallet_keys::MAX_WALLET_PASSWORD_BYTES,
);
const MIN_ENCRYPTED_WALLET_GRANT_LEN: usize = checked_add(
    PASSWORD_GRANT_HEADER_LEN,
    checked_add(GCM_IV_LEN, GCM_TAG_LEN),
);
const MAX_ENCRYPTED_WALLET_GRANT_LEN: usize =
    checked_add(MAX_PASSWORD_GRANT_LEN, checked_add(GCM_IV_LEN, GCM_TAG_LEN));

fn state(e: &mut JNIEnv<'_>, a: &JObject<'_>, request_id: Option<i64>, success: bool) -> JR<()> {
    let data = request_id
        .map(|id| biometric_response(id, &[]))
        .unwrap_or_default();
    state_data(e, a, data, success)
}
fn state_data(
    e: &mut JNIEnv<'_>,
    a: &JObject<'_>,
    data: Zeroizing<Vec<u8>>,
    success: bool,
) -> JR<()> {
    render::dispatch(e, a, 15, if success { 1. } else { 0. }, 0., data)
}
fn callback_object_is_current(e: &mut JNIEnv<'_>, a: &JObject<'_>, cb: &JObject<'_>) -> JR<bool> {
    let current = get(e, a, "auth", AUTH)?;
    Ok(!current.is_null() && e.is_same_object(cb, &current)?)
}
fn callback_is_current(e: &mut JNIEnv<'_>, a: &JObject<'_>, cb: &JObject<'_>) -> JR<bool> {
    // Queued starts require both listener identity and a valid request marker.
    // Controller liveness is separately enforced by the reservation CAS just
    // before the main-handler calls start().
    let current = get(e, a, "auth", AUTH)?;
    if current.is_null() || !e.is_same_object(cb, &current)? {
        return Ok(false);
    }
    let candidate = callback_request_id(e, cb)?;
    let active = callback_request_id(e, &current)?;
    Ok(biometric_callback_is_current(Some(active), candidate))
}
fn detach_and_cancel_callback(e: &mut JNIEnv<'_>, a: &JObject<'_>, cb: &JObject<'_>) -> JR<()> {
    // Cleanup is keyed by callback-object identity rather than parsing the
    // grant marker: finish() deliberately zeroizes that Java array before
    // detach runs, and malformed grants must not leave a prompt attached.
    if callback_object_is_current(e, a, cb)? {
        reset(e, a, "auth", AUTH)?;
    }
    let memory = get(e, cb, "grant", "[B")?;
    if !memory.is_null() {
        wipe_bytes(e, &memory)?;
    }
    reset(e, cb, "grant", "[B")?;
    reset(e, cb, "cipher", CIPHER)?;
    let signal = get(e, cb, "signal", SIGNAL)?;
    if !signal.is_null() {
        void(e, &signal, "cancel")?;
    }
    Ok(())
}
pub(super) fn cancel(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<()> {
    let cb = get(e, a, "auth", AUTH)?;
    if cb.is_null() {
        return Ok(());
    }
    detach_and_cancel_callback(e, a, &cb)
}
pub(super) fn begin(
    e: &mut JNIEnv<'_>,
    a: &JObject<'_>,
    op: String,
    request: Option<i64>,
) -> JR<()> {
    if op == "disable" {
        cancel(e, a)?;
        let generation = number(e, a, "epoch")?;
        return task::on(e, a, "render", move |e, a| {
            render::begin_biometric(&op, request);
            task::on(e, a, "main", move |e, a| {
                if !valid(e, a, generation)? {
                    return Ok(());
                }
                if yes(e, a, "active")? {
                    let no_callback = JObject::null();
                    if start(e, a, &no_callback, &op, None, &[]).is_err() {
                        state(e, a, None, false)?;
                    }
                } else {
                    state(e, a, None, false)?;
                }
                Ok(())
            })
        });
    }
    let Some(start_token) = request.filter(|request_id| *request_id > 0) else {
        return Err(invalid());
    };
    let current = get(e, a, "auth", AUTH)?;
    if !current.is_null() {
        let Ok(current_id) = callback_request_id(e, &current) else {
            return Ok(());
        };
        if !biometric_callback_can_replace(Some(current_id), start_token) {
            return Ok(());
        }
        detach_and_cancel_callback(e, a, &current)?;
    }
    let cb = listener(e, "Auth", a)?;
    set_callback_request_id(e, &cb, start_token)?;
    set(e, a, "auth", AUTH, &cb)?;
    let callback = e.new_global_ref(&cb)?;
    let generation = number(e, a, "epoch")?;
    let queued = task::on(e, a, "render", move |e, a| {
        if !callback_is_current(e, a, callback.as_obj())? {
            return Ok(());
        }
        let request = render::begin_biometric(&op, request);
        let Some((request_id, live_reservation)) = request else {
            let callback = e.new_global_ref(callback.as_obj())?;
            let callback_for_check = e.new_global_ref(callback.as_obj())?;
            let queued = task::on(e, a, "main", move |e, a| {
                if valid(e, a, generation)? && callback_is_current(e, a, callback.as_obj())? {
                    detach_and_cancel_callback(e, a, callback.as_obj())?;
                }
                Ok(())
            });
            if queued.is_err() && callback_is_current(e, a, callback_for_check.as_obj())? {
                detach_and_cancel_callback(e, a, callback_for_check.as_obj())?;
            }
            return queued;
        };
        set_callback_request_id(e, callback.as_obj(), request_id)?;
        let grant = if op == "enroll" {
            render::take_output()
        } else {
            Zeroizing::default()
        };
        let callback = e.new_global_ref(callback.as_obj())?;
        let callback_for_check = e.new_global_ref(callback.as_obj())?;
        let queued = task::on(e, a, "main", move |e, a| {
            if !valid(e, a, generation)? || !callback_is_current(e, a, callback.as_obj())? {
                return Ok(());
            }
            if !yes(e, a, "active")? {
                detach_and_cancel_callback(e, a, callback.as_obj())?;
                state(e, a, Some(request_id), false)?;
                return Ok(());
            }
            if !Controller::claim_biometric_start(&live_reservation, request_id) {
                detach_and_cancel_callback(e, a, callback.as_obj())?;
                return Ok(());
            }
            if start(e, a, callback.as_obj(), &op, Some(request_id), &grant).is_err()
                && callback_is_current(e, a, callback.as_obj())?
            {
                clear(e);
                detach_and_cancel_callback(e, a, callback.as_obj())?;
                state(e, a, Some(request_id), false)?;
            }
            Ok(())
        });
        if queued.is_err() && callback_is_current(e, a, callback_for_check.as_obj())? {
            detach_and_cancel_callback(e, a, callback_for_check.as_obj())?;
        }
        queued
    });
    if queued.is_err() && callback_is_current(e, a, &cb)? {
        detach_and_cancel_callback(e, a, &cb)?;
    }
    queued
}

fn generate<'a>(
    e: &mut JNIEnv<'a>,
    alias: &JObject<'_>,
    provider: &JObject<'_>,
) -> JR<JObject<'a>> {
    let alg = e.new_string("AES")?;
    let generator = e
        .call_static_method(
            "javax/crypto/KeyGenerator",
            "getInstance",
            "(Ljava/lang/String;Ljava/lang/String;)Ljavax/crypto/KeyGenerator;",
            &[JValue::Object(&alg), JValue::Object(provider)],
        )?
        .l()?;
    let policy = e.new_object(
        "android/security/keystore/KeyGenParameterSpec$Builder",
        "(Ljava/lang/String;I)V",
        &[JValue::Object(alias), JValue::Int(3)],
    )?;
    e.call_method(
        &policy,
        "setKeySize",
        format!("(I){KEY_POLICY}"),
        &[JValue::Int(256)],
    )?;
    for (name, s) in [
        ("setBlockModes", "GCM"),
        ("setEncryptionPaddings", "NoPadding"),
    ] {
        let word = e.new_string(s)?;
        let arg = e.new_object_array(1, "java/lang/String", &word)?;
        e.call_method(
            &policy,
            name,
            format!("([Ljava/lang/String;){KEY_POLICY}"),
            &[JValue::Object(&arg)],
        )?;
    }
    for name in [
        "setUserAuthenticationRequired",
        "setInvalidatedByBiometricEnrollment",
    ] {
        e.call_method(
            &policy,
            name,
            format!("(Z){KEY_POLICY}"),
            &[JValue::Bool(1)],
        )?;
    }
    if sdk(e)? >= 30 {
        // Per-use KeyProperties.AUTH_BIOMETRIC_STRONG | AUTH_DEVICE_CREDENTIAL
        e.call_method(
            &policy,
            "setUserAuthenticationParameters",
            format!("(II){KEY_POLICY}"),
            &[JValue::Int(0), JValue::Int(3)],
        )?;
    } else {
        e.call_method(
            &policy,
            "setUserAuthenticationValidityDurationSeconds",
            format!("(I){KEY_POLICY}"),
            &[JValue::Int(-1)],
        )?;
    }
    let spec = object(
        e,
        &policy,
        "build",
        "Landroid/security/keystore/KeyGenParameterSpec;",
    )?;
    e.call_method(
        &generator,
        "init",
        "(Ljava/security/spec/AlgorithmParameterSpec;)V",
        &[JValue::Object(&spec)],
    )?;
    object(e, &generator, "generateKey", "Ljavax/crypto/SecretKey;")
}
fn start(
    e: &mut JNIEnv<'_>,
    a: &JObject<'_>,
    cb: &JObject<'_>,
    op: &str,
    request_id: Option<i64>,
    grant: &[u8],
) -> JR<()> {
    let wallet_file = private_root(e, a)?.join(WALLET_GRANT);
    // Never replace the Keystore key while an accepted wallet envelope still
    // refers to it. Removing an existing enrollment is a separate explicit
    // disable action; an interrupted new enrollment must leave it usable.
    if op == "enroll" {
        ensure(!wallet_file.is_file())?;
    }
    let wallet_mode = op == "enroll" || op == "approve" || wallet_file.is_file();
    let alias_name = if wallet_mode { "wallet.v1" } else { "view.v1" };
    let alias = e.new_string(format!("{}.{}", harbor_net::APPLICATION_ID, alias_name))?;
    let provider = e.new_string(PROVIDER)?;
    let store = e
        .call_static_method(
            "java/security/KeyStore",
            "getInstance",
            "(Ljava/lang/String;)Ljava/security/KeyStore;",
            &[JValue::Object(&provider)],
        )?
        .l()?;
    e.call_method(
        &store,
        "load",
        "(Ljava/security/KeyStore$LoadStoreParameter;)V",
        &[JValue::Object(&JObject::null())],
    )?;
    let file = if wallet_mode {
        wallet_file
    } else {
        private_root(e, a)?.join(GRANT)
    };
    if op == "disable" {
        for suffix in ["wallet.v1", "view.v1"] {
            let alias = e.new_string(format!("{}.{}", harbor_net::APPLICATION_ID, suffix))?;
            e.call_method(
                &store,
                "deleteEntry",
                "(Ljava/lang/String;)V",
                &[JValue::Object(&alias)],
            )?;
        }
        for name in [GRANT, WALLET_GRANT] {
            if let Err(err) = std::fs::remove_file(private_root(e, a)?.join(name)) {
                ensure(err.kind() == std::io::ErrorKind::NotFound)?;
            }
        }
        cancel(e, a)?;
        return state(e, a, None, true);
    }
    let enroll = op == "enroll";
    let approve = op == "approve";
    ensure(enroll || op == "unlock" || approve)?;
    ensure(callback_is_current(e, a, cb)?)?;
    let request_id = request_id.filter(|id| *id > 0).ok_or_else(invalid)?;
    let api = sdk(e)?;
    if api >= 30 {
        let manager = service(e, a, "biometric")?;
        ensure(
            e.call_method(
                manager,
                "canAuthenticate",
                "(I)I",
                &[JValue::Int(AUTHENTICATORS)],
            )?
            .i()?
                == 0,
        )?;
    }
    let transformation = e.new_string("AES/GCM/NoPadding")?;
    let cipher = e
        .call_static_method(
            "javax/crypto/Cipher",
            "getInstance",
            "(Ljava/lang/String;)Ljavax/crypto/Cipher;",
            &[JValue::Object(&transformation)],
        )?
        .l()?;
    flag(e, cb, "enroll", enroll)?;
    flag(e, cb, "wallet", wallet_mode)?;
    flag(e, cb, "approve", approve)?;
    set(e, cb, "cipher", CIPHER, &cipher)?;
    if enroll {
        ensure(
            (PASSWORD_GRANT_HEADER_LEN..=MAX_PASSWORD_GRANT_LEN).contains(&grant.len())
                && &grant[..4] == b"HBP1",
        )?;
        e.call_method(
            &store,
            "deleteEntry",
            "(Ljava/lang/String;)V",
            &[JValue::Object(&alias)],
        )?;
        let key = generate(e, &alias, &provider)?;
        e.call_method(
            &cipher,
            "init",
            "(ILjava/security/Key;)V",
            &[JValue::Int(1), JValue::Object(&key)],
        )?;
        let packed = biometric_response(request_id, grant);
        let bytes = e.byte_array_from_slice(&packed)?;
        set(e, cb, "grant", "[B", &bytes)?;
    } else {
        let encrypted = Zeroizing::new(
            files::read(&file, MAX_ENCRYPTED_WALLET_GRANT_LEN).map_err(|_| invalid())?,
        );
        if wallet_mode {
            ensure(
                (MIN_ENCRYPTED_WALLET_GRANT_LEN..=MAX_ENCRYPTED_WALLET_GRANT_LEN)
                    .contains(&encrypted.len()),
            )?;
        } else {
            ensure(encrypted.len() == 128)?;
        }
        let key = e
            .call_method(
                &store,
                "getKey",
                "(Ljava/lang/String;[C)Ljava/security/Key;",
                &[JValue::Object(&alias), JValue::Object(&JObject::null())],
            )?
            .l()?;
        let iv = e.byte_array_from_slice(&encrypted[..GCM_IV_LEN])?;
        let spec = e.new_object(
            "javax/crypto/spec/GCMParameterSpec",
            "(I[B)V",
            &[JValue::Int(128), JValue::Object(&iv)],
        )?;
        e.call_method(
            &cipher,
            "init",
            "(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V",
            &[JValue::Int(2), JValue::Object(&key), JValue::Object(&spec)],
        )?;
        let packed = biometric_response(request_id, &encrypted[GCM_IV_LEN..]);
        let bytes = e.byte_array_from_slice(&packed)?;
        set(e, cb, "grant", "[B", &bytes)?;
    }
    let signal = e.new_object("android/os/CancellationSignal", "()V", &[])?;
    set(e, cb, "signal", SIGNAL, &signal)?;
    let b = widget(e, "android/hardware/biometrics/BiometricPrompt$Builder", a)?;
    let title = if enroll {
        "Enable wallet actions"
    } else if approve {
        "Authorize wallet action"
    } else {
        "Unlock Harbor"
    };
    let subtitle = if wallet_mode {
        format!("{} · Fresh authentication required", harbor_net::BADGE)
    } else {
        format!("{} · View only", harbor_net::BADGE)
    };
    for (method, word) in [("setTitle", title), ("setSubtitle", subtitle.as_str())] {
        let s = e.new_string(word)?;
        e.call_method(
            &b,
            method,
            format!("(Ljava/lang/CharSequence;){PROMPT}"),
            &[JValue::Object(&s)],
        )?;
    }
    let executor = object(e, a, "getMainExecutor", "Ljava/util/concurrent/Executor;")?;
    if api >= 30 {
        e.call_method(
            &b,
            "setAllowedAuthenticators",
            format!("(I){PROMPT}"),
            &[JValue::Int(AUTHENTICATORS)],
        )?;
    } else {
        let label = e.new_string("Cancel")?;
        e.call_method(&b,"setNegativeButton",format!("(Ljava/lang/CharSequence;Ljava/util/concurrent/Executor;Landroid/content/DialogInterface$OnClickListener;){PROMPT}"),&[JValue::Object(&label),JValue::Object(&executor),JValue::Object(cb)])?;
    }
    let prompt = object(
        e,
        &b,
        "build",
        "Landroid/hardware/biometrics/BiometricPrompt;",
    )?;
    let crypto = e.new_object(
        "android/hardware/biometrics/BiometricPrompt$CryptoObject",
        "(Ljavax/crypto/Cipher;)V",
        &[JValue::Object(&cipher)],
    )?;
    e.call_method(
        &prompt,
        "authenticate",
        concat!(
            "(Landroid/hardware/biometrics/BiometricPrompt$CryptoObject;",
            "Landroid/os/CancellationSignal;Ljava/util/concurrent/Executor;",
            "Landroid/hardware/biometrics/BiometricPrompt$AuthenticationCallback;)V"
        ),
        &[
            JValue::Object(&crypto),
            JValue::Object(&signal),
            JValue::Object(&executor),
            JValue::Object(cb),
        ],
    )?;
    Ok(())
}
fn callback_request_id(e: &mut JNIEnv<'_>, cb: &JObject<'_>) -> JR<i64> {
    let memory = JByteArray::from(get(e, cb, "grant", "[B")?);
    let packed = Zeroizing::new(e.convert_byte_array(&memory)?);
    let Some((request_id, _)) = split_biometric_response(&packed) else {
        return Err(invalid());
    };
    Ok(request_id)
}
fn set_callback_request_id(e: &mut JNIEnv<'_>, cb: &JObject<'_>, request_id: i64) -> JR<()> {
    ensure(request_id > 0)?;
    let marker = biometric_response(request_id, &[]);
    let bytes = e.byte_array_from_slice(&marker)?;
    set(e, cb, "grant", "[B", &bytes)
}

enum FinishedBiometric {
    Enrollment {
        request_id: i64,
        encrypted_wallet_grant: Zeroizing<Vec<u8>>,
    },
    Grant {
        request_id: i64,
        grant: Zeroizing<Vec<u8>>,
    },
}

fn finish(e: &mut JNIEnv<'_>, cb: &JObject<'_>) -> JR<FinishedBiometric> {
    let cipher = get(e, cb, "cipher", CIPHER)?;
    let memory = JByteArray::from(get(e, cb, "grant", "[B")?);
    let packed = Zeroizing::new(e.convert_byte_array(&memory)?);
    wipe_bytes(e, &memory)?;
    let (request_id, ciphertext) = split_biometric_response(&packed).ok_or_else(invalid)?;
    let bytes = e.byte_array_from_slice(ciphertext)?;
    let domain = if yes(e, cb, "wallet")? {
        WALLET_DOMAIN
    } else {
        VIEW_DOMAIN
    };
    let aad = e.byte_array_from_slice(domain)?;
    e.call_method(&cipher, "updateAAD", "([B)V", &[JValue::Object(&aad)])?;
    let raw = JByteArray::from(
        e.call_method(&cipher, "doFinal", "([B)[B", &[JValue::Object(&bytes)])?
            .l()?,
    );
    let data = e.convert_byte_array(&raw).map(Zeroizing::new);
    if data.is_err() {
        clear(e);
    }
    wipe_bytes(e, &bytes)?;
    wipe_bytes(e, &raw)?;
    let grant = data?;
    if yes(e, cb, "enroll")? {
        let iv = JByteArray::from(object(e, &cipher, "getIV", "[B")?);
        let mut encrypted = Zeroizing::new(e.convert_byte_array(&iv)?);
        ensure(
            encrypted.len() == GCM_IV_LEN
                && (PASSWORD_GRANT_HEADER_LEN..=MAX_PASSWORD_GRANT_LEN).contains(&grant.len()),
        )?;
        encrypted.extend_from_slice(&grant);
        Ok(FinishedBiometric::Enrollment {
            request_id,
            encrypted_wallet_grant: encrypted,
        })
    } else if yes(e, cb, "wallet")? {
        ensure(
            (PASSWORD_GRANT_HEADER_LEN..=MAX_PASSWORD_GRANT_LEN).contains(&grant.len())
                && &grant[..4] == b"HBP1",
        )?;
        Ok(FinishedBiometric::Grant { request_id, grant })
    } else {
        ensure(grant.len() == 100)?;
        Ok(FinishedBiometric::Grant { request_id, grant })
    }
}
pub(super) fn resume(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<()> {
    let cb = get(e, a, "auth", AUTH)?;
    if cb.is_null() || !yes(e, &cb, "approved")? || !yes(e, a, "active")? {
        return Ok(());
    }
    let request_id = callback_request_id(e, &cb).ok();
    let approve = yes(e, &cb, "approve")?;
    let enroll = yes(e, &cb, "enroll")?;
    let result = finish(e, &cb);
    if result.is_err() {
        clear(e);
    }
    detach_and_cancel_callback(e, a, &cb)?;
    match result {
        Ok(FinishedBiometric::Grant {
            request_id: id,
            grant,
        }) if request_id == Some(id) && !grant.is_empty() => {
            let response = biometric_response(id, &grant);
            render::dispatch(e, a, if approve { 21 } else { 14 }, 0., 0., response)
        }
        Ok(FinishedBiometric::Enrollment {
            request_id: id,
            encrypted_wallet_grant,
        }) if request_id == Some(id) && enroll => {
            let response = biometric_response(id, &encrypted_wallet_grant);
            state_data(e, a, response, true)
        }
        _ => state(e, a, request_id, false),
    }
}
fn current<'a>(e: &mut JNIEnv<'a>, cb: &JObject<'_>) -> JR<Option<JObject<'a>>> {
    let Some(a) = owner(e, cb)? else {
        return Ok(None);
    };
    let stored = get(e, &a, "auth", AUTH)?;
    Ok(e.is_same_object(cb, &stored)?.then_some(a))
}
fn fail(e: &mut JNIEnv<'_>, cb: &JObject<'_>) -> JR<()> {
    if let Some(a) = current(e, cb)? {
        let request_id = callback_request_id(e, cb).ok();
        cancel(e, &a)?;
        state(e, &a, request_id, false)?;
    }
    Ok(())
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Auth_onAuthenticationSucceeded(
    e: JNIEnv,
    cb: JObject,
    r: JObject,
) {
    invoke(e, "unlock rejected", |e| {
        let Some(a) = current(e, &cb)? else {
            return Ok(());
        };
        let crypto = object(
            e,
            &r,
            "getCryptoObject",
            "Landroid/hardware/biometrics/BiometricPrompt$CryptoObject;",
        )?;
        let received = object(e, &crypto, "getCipher", CIPHER)?;
        let expected = get(e, &cb, "cipher", CIPHER)?;
        if expected.is_null() || !e.is_same_object(&expected, &received)? {
            return fail(e, &cb);
        }
        flag(e, &cb, "approved", true)?;
        resume(e, &a)
    });
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Auth_onAuthenticationError(
    e: JNIEnv,
    cb: JObject,
    _code: jint,
    _msg: JObject,
) {
    invoke(e, "unlock canceled", |e| fail(e, &cb));
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Auth_onClick(
    e: JNIEnv,
    cb: JObject,
    _d: JObject,
    _n: jint,
) {
    invoke(e, "unlock canceled", |e| fail(e, &cb));
}
