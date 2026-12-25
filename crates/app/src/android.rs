//! Native Android front end. The Android runtime creates the Activity and
//! services declared by android-glue. Their behavior is implemented here.
//! Only the render thread holds a controller. The :sync process never opens
//! the encrypted signing wallet. No JNI reference outlives its local frame
//! unless explicitly promoted to a GlobalRef.
use crate::{Controller, Effect, model::Screen};
use jni::{
    JNIEnv,
    errors::{Error as JError, Result as JR},
    objects::{GlobalRef, JByteArray, JIntArray, JObject, JString, JValue},
    sys::{jboolean, jint, jobject},
};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    sync::{
        LazyLock, Mutex, OnceLock,
        atomic::{AtomicI64, Ordering},
    },
};
use sync_engine as engine;
use wallet_view::View;
use zeroize::{Zeroize, Zeroizing};

/// Packaging validates that the manifest and the native code target the
/// same chain. This exported marker also survives stripping.
#[used]
#[unsafe(no_mangle)]
pub static HARBOR_NETWORK: [u8; 80] = {
    let mut data = [0; 80];
    let (prefix, suffix) = data.split_at_mut(15);
    prefix.copy_from_slice(b"HARBOR-PROFILE:");
    suffix
        .split_at_mut(64)
        .0
        .copy_from_slice(harbor_net::GENESIS.as_bytes());
    data
};
/// Embedded in each Android native library so release tooling can inspect the
/// compiled Mainnet signer policy inside the exact APK it is about to sign.
#[used]
#[unsafe(no_mangle)]
pub static HARBOR_EXTERNAL_MAINNET_SIGNER: [u8; 32] = if wallet_state::EXTERNAL_MAINNET_SIGNER_ONLY
{
    *b"HARBOR-EXTERNAL-MAINNET-SIGNER:1"
} else {
    *b"HARBOR-EXTERNAL-MAINNET-SIGNER:0"
};
#[cfg(feature = "unified-android")]
#[used]
#[unsafe(no_mangle)]
pub static HARBOR_UNIFIED: [u8; 16] = *b"HARBOR-UNIFIED:1";

const UNIFIED: bool = cfg!(feature = "unified-android");
const APP_ID: &str = if UNIFIED {
    harbor_net::ANDROID_UNIFIED_ID
} else {
    harbor_net::APPLICATION_ID
};
const ACT: &str = "Lorg/harbor/testnet/Main;";
const SURFACE: &str = "Lorg/harbor/testnet/Surface;";
const HANDLER: &str = "Landroid/os/Handler;";
const RUNNABLE: &str = "Ljava/lang/Runnable;";
const DIALOG: &str = "Landroid/app/AlertDialog;";
const EDITOR: &str = "Landroid/widget/EditText;";
const AUTH: &str = "Lorg/harbor/testnet/Auth;";
const LENS: &str = "Lorg/harbor/testnet/Lens;";
const URI: &str = "Landroid/net/Uri;";
const BITMAP: &str = "Landroid/graphics/Bitmap;";
const OFF: &str = "Lorg/harbor/testnet/ScreenOff;";

fn invalid() -> JError {
    JError::NullPtr("invalid platform state")
}
fn ensure(ok: bool) -> JR<()> {
    if ok { Ok(()) } else { Err(invalid()) }
}
fn clear(e: &mut JNIEnv<'_>) {
    if e.exception_check().unwrap_or(false) {
        let _ = e.exception_clear();
    }
}
/// No Rust panic may cross a native callback. Never log content or exception
/// messages (e.g. a document URI, payment code or a keyboard suggestion).
fn invoke<'a, T: Default>(
    mut e: JNIEnv<'a>,
    tag: &'static str,
    f: impl FnOnce(&mut JNIEnv<'a>) -> JR<T>,
) -> T {
    match catch_unwind(AssertUnwindSafe(|| f(&mut e))) {
        Ok(Ok(result)) => result,
        _ => {
            clear(&mut e);
            if let (Ok(name), Ok(label)) = (e.new_string("Harbor"), e.new_string(tag)) {
                let _ = e.call_static_method(
                    "android/util/Log",
                    "w",
                    "(Ljava/lang/String;Ljava/lang/String;)I",
                    &[JValue::Object(&name), JValue::Object(&label)],
                );
            }
            clear(&mut e);
            T::default()
        }
    }
}
fn get<'a>(e: &mut JNIEnv<'a>, o: &JObject<'_>, name: &str, sig: &str) -> JR<JObject<'a>> {
    e.get_field(o, name, sig)?.l()
}
fn set(e: &mut JNIEnv<'_>, o: &JObject<'_>, name: &str, sig: &str, value: &JObject<'_>) -> JR<()> {
    e.set_field(o, name, sig, JValue::Object(value))
}
fn reset(e: &mut JNIEnv<'_>, o: &JObject<'_>, name: &str, sig: &str) -> JR<()> {
    set(e, o, name, sig, &JObject::null())
}
fn yes(e: &mut JNIEnv<'_>, o: &JObject<'_>, name: &str) -> JR<bool> {
    e.get_field(o, name, "Z")?.z()
}
fn flag(e: &mut JNIEnv<'_>, o: &JObject<'_>, name: &str, value: bool) -> JR<()> {
    e.set_field(o, name, "Z", JValue::Bool(value.into()))
}
fn number(e: &mut JNIEnv<'_>, o: &JObject<'_>, name: &str) -> JR<i32> {
    e.get_field(o, name, "I")?.i()
}
fn assign(e: &mut JNIEnv<'_>, o: &JObject<'_>, name: &str, value: i32) -> JR<()> {
    e.set_field(o, name, "I", JValue::Int(value))
}
fn int(e: &mut JNIEnv<'_>, o: &JObject<'_>, method: &str) -> JR<i32> {
    e.call_method(o, method, "()I", &[])?.i()
}
fn void(e: &mut JNIEnv<'_>, o: &JObject<'_>, method: &str) -> JR<()> {
    e.call_method(o, method, "()V", &[])?;
    Ok(())
}
fn boolean(e: &mut JNIEnv<'_>, o: &JObject<'_>, method: &str, v: bool) -> JR<()> {
    e.call_method(o, method, "(Z)V", &[JValue::Bool(v.into())])?;
    Ok(())
}
fn integer(e: &mut JNIEnv<'_>, o: &JObject<'_>, method: &str, v: i32) -> JR<()> {
    e.call_method(o, method, "(I)V", &[JValue::Int(v)])?;
    Ok(())
}
fn object<'a>(e: &mut JNIEnv<'a>, o: &JObject<'_>, method: &str, sig: &str) -> JR<JObject<'a>> {
    e.call_method(o, method, format!("(){sig}"), &[])?.l()
}
fn text(e: &mut JNIEnv<'_>, s: JObject<'_>) -> JR<String> {
    Ok(e.get_string(&JString::from(s))?.into())
}
fn service<'a>(e: &mut JNIEnv<'a>, context: &JObject<'_>, name: &str) -> JR<JObject<'a>> {
    let key = e.new_string(name)?;
    let s = e
        .call_method(
            context,
            "getSystemService",
            "(Ljava/lang/String;)Ljava/lang/Object;",
            &[JValue::Object(&key)],
        )?
        .l()?;
    ensure(!s.is_null())?;
    Ok(s)
}
fn sdk(e: &mut JNIEnv<'_>) -> JR<i32> {
    e.get_static_field("android/os/Build$VERSION", "SDK_INT", "I")?
        .i()
}
fn private_root(e: &mut JNIEnv<'_>, c: &JObject<'_>) -> JR<PathBuf> {
    let package = object(e, c, "getPackageName", "Ljava/lang/String;")?;
    ensure(text(e, package)? == APP_ID)?;
    let app_dir = object(e, c, "getNoBackupFilesDir", "Ljava/io/File;")?;
    let path = object(e, &app_dir, "getAbsolutePath", "Ljava/lang/String;")?;
    let mut path = PathBuf::from(text(e, path)?);
    ensure(path.is_absolute())?;
    if UNIFIED {
        path.push(harbor_net::NAME);
        std::fs::create_dir_all(&path).map_err(|_| invalid())?;
    }
    Ok(path)
}
fn widget<'a>(e: &mut JNIEnv<'a>, name: &str, context: &JObject<'_>) -> JR<JObject<'a>> {
    e.new_object(
        name,
        "(Landroid/content/Context;)V",
        &[JValue::Object(context)],
    )
}
fn listener<'a>(e: &mut JNIEnv<'a>, name: &str, a: &JObject<'_>) -> JR<JObject<'a>> {
    let listener = e.new_object(format!("org/harbor/testnet/{name}"), "()V", &[])?;
    set(e, &listener, "activity", ACT, a)?;
    let epoch = number(e, a, "epoch")?;
    assign(e, &listener, "epoch", epoch)?;
    Ok(listener)
}
fn valid(e: &mut JNIEnv<'_>, a: &JObject<'_>, epoch: i32) -> JR<bool> {
    Ok(!a.is_null() && !yes(e, a, "closed")? && number(e, a, "epoch")? == epoch)
}
fn owner<'a>(e: &mut JNIEnv<'a>, callback: &JObject<'_>) -> JR<Option<JObject<'a>>> {
    let a = get(e, callback, "activity", ACT)?;
    let epoch = number(e, callback, "epoch")?;
    Ok(valid(e, &a, epoch)?.then_some(a))
}
fn wipe_bytes(e: &mut JNIEnv<'_>, array: &JObject<'_>) -> JR<()> {
    if !array.is_null() {
        e.call_static_method(
            "java/util/Arrays",
            "fill",
            "([BB)V",
            &[JValue::Object(array), JValue::Byte(0)],
        )?;
    }
    Ok(())
}

mod activity;
mod biometry;
mod camera;
mod dialogs;
mod render;
mod task;
mod worker;
