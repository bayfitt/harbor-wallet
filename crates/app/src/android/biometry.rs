//! Android Keystore per-operation user authentication for wallet-password
//! actions. The wallet password is released only after OS authentication.
use super::*;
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

fn state(e: &mut JNIEnv<'_>, a: &JObject<'_>, success: bool) -> JR<()> {
    render::dispatch(
        e,
        a,
        15,
        if success { 1. } else { 0. },
        0.,
        Zeroizing::default(),
    )
}
pub(super) fn cancel(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<()> {
    let cb = get(e, a, "auth", AUTH)?;
    if cb.is_null() {
        return Ok(());
    }
    reset(e, a, "auth", AUTH)?;
    let memory = get(e, &cb, "grant", "[B")?;
    wipe_bytes(e, &memory)?;
    reset(e, &cb, "grant", "[B")?;
    reset(e, &cb, "cipher", CIPHER)?;
    let signal = get(e, &cb, "signal", SIGNAL)?;
    if !signal.is_null() {
        void(e, &signal, "cancel")?;
    }
    Ok(())
}
pub(super) fn begin(e: &mut JNIEnv<'_>, a: &JObject<'_>, op: String) -> JR<()> {
    cancel(e, a)?;
    let cb = listener(e, "Auth", a)?;
    set(e, a, "auth", AUTH, &cb)?;
    let generation = number(e, a, "epoch")?;
    task::on(e, a, "render", move |e, a| {
        let grant = if op == "enroll" {
            render::take_output()
        } else {
            Zeroizing::default()
        };
        task::on(e, a, "main", move |e, a| {
            if !valid(e, a, generation)? || get(e, a, "auth", AUTH)?.is_null() {
                return Ok(());
            }
            if !yes(e, a, "active")? || start(e, a, &op, &grant).is_err() {
                clear(e);
                cancel(e, a)?;
                state(e, a, false)?;
            }
            Ok(())
        })
    })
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
fn start(e: &mut JNIEnv<'_>, a: &JObject<'_>, op: &str, grant: &[u8]) -> JR<()> {
    let wallet_file = private_root(e, a)?.join(WALLET_GRANT);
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
        return state(e, a, true);
    }
    let enroll = op == "enroll";
    let approve = op == "approve";
    ensure(enroll || op == "unlock" || approve)?;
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
    let cb = get(e, a, "auth", AUTH)?;
    flag(e, &cb, "enroll", enroll)?;
    flag(e, &cb, "wallet", wallet_mode)?;
    flag(e, &cb, "approve", approve)?;
    set(e, &cb, "cipher", CIPHER, &cipher)?;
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
        let bytes = e.byte_array_from_slice(grant)?;
        set(e, &cb, "grant", "[B", &bytes)?;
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
        let bytes = e.byte_array_from_slice(&encrypted[GCM_IV_LEN..])?;
        set(e, &cb, "grant", "[B", &bytes)?;
    }
    let signal = e.new_object("android/os/CancellationSignal", "()V", &[])?;
    set(e, &cb, "signal", SIGNAL, &signal)?;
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
        e.call_method(&b,"setNegativeButton",format!("(Ljava/lang/CharSequence;Ljava/util/concurrent/Executor;Landroid/content/DialogInterface$OnClickListener;){PROMPT}"),&[JValue::Object(&label),JValue::Object(&executor),JValue::Object(&cb)])?;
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
            JValue::Object(&cb),
        ],
    )?;
    Ok(())
}
fn finish(e: &mut JNIEnv<'_>, a: &JObject<'_>, cb: &JObject<'_>) -> JR<Zeroizing<Vec<u8>>> {
    let cipher = get(e, cb, "cipher", CIPHER)?;
    let bytes = get(e, cb, "grant", "[B")?;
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
        files::atomic(&private_root(e, a)?.join(WALLET_GRANT), &encrypted, true)
            .map_err(|_| invalid())?;
        Ok(Zeroizing::default())
    } else if yes(e, cb, "wallet")? {
        ensure(
            (PASSWORD_GRANT_HEADER_LEN..=MAX_PASSWORD_GRANT_LEN).contains(&grant.len())
                && &grant[..4] == b"HBP1",
        )?;
        Ok(grant)
    } else {
        ensure(grant.len() == 100)?;
        Ok(grant)
    }
}
pub(super) fn resume(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<()> {
    let cb = get(e, a, "auth", AUTH)?;
    if cb.is_null() || !yes(e, &cb, "approved")? || !yes(e, a, "active")? {
        return Ok(());
    }
    let result = finish(e, a, &cb);
    if result.is_err() {
        clear(e);
    }
    cancel(e, a)?;
    match result {
        Ok(grant) if !grant.is_empty() && yes(e, &cb, "approve")? => {
            render::dispatch(e, a, 21, 0., 0., grant)
        }
        Ok(grant) if !grant.is_empty() => render::dispatch(e, a, 14, 0., 0., grant),
        other => state(e, a, other.is_ok()),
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
        cancel(e, &a)?;
        state(e, &a, false)?;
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
