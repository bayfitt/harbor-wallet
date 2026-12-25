//! Minimal Android lifecycle adapter. Clear the displayed bitmap synchronously
//! before returning to Android. Advance the epoch before canceling listeners.
use super::*;

pub(super) fn protect(e: &mut JNIEnv<'_>, o: &JObject<'_>) -> JR<()> {
    let win = object(e, o, "getWindow", "Landroid/view/Window;")?;
    integer(e, &win, "addFlags", 0x2000)?; // FLAG_SECURE
    if sdk(e)? >= 31 {
        boolean(e, &win, "setHideOverlayWindows", true)?;
    }
    Ok(())
}
pub(super) fn available(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<bool> {
    Ok(yes(e, a, "active")?
        && !yes(e, a, "closed")?
        && !yes(e, a, "waiting")?
        && !yes(e, a, "picking")?
        && get(e, a, "dialog", DIALOG)?.is_null()
        && get(e, a, "auth", AUTH)?.is_null())
}
pub(super) fn view(e: &mut JNIEnv<'_>, a: &JObject<'_>, v: &JObject<'_>) -> JR<()> {
    e.call_method(
        a,
        "setContentView",
        "(Landroid/view/View;)V",
        &[JValue::Object(v)],
    )?;
    Ok(())
}
pub(super) fn label(e: &mut JNIEnv<'_>, v: &JObject<'_>, message: &str) -> JR<()> {
    let text = e.new_string(message)?;
    e.call_method(
        v,
        "setText",
        "(Ljava/lang/CharSequence;)V",
        &[JValue::Object(&text)],
    )?;
    Ok(())
}
pub(super) fn add(
    e: &mut JNIEnv<'_>,
    box_: &JObject<'_>,
    item: &JObject<'_>,
    width: i32,
    height: i32,
) -> JR<()> {
    e.call_method(
        box_,
        "addView",
        "(Landroid/view/View;II)V",
        &[
            JValue::Object(item),
            JValue::Int(width),
            JValue::Int(height),
        ],
    )?;
    Ok(())
}
pub(super) fn fail(e: &mut JNIEnv<'_>, a: &JObject<'_>, msg: &str) -> JR<()> {
    if yes(e, a, "closed")? {
        return Ok(());
    }
    let label_view = widget(e, "android/widget/TextView", a)?;
    label(e, &label_view, msg)?;
    integer(e, &label_view, "setGravity", 17)?;
    view(e, a, &label_view)
}
pub(super) fn register(
    e: &mut JNIEnv<'_>,
    c: &JObject<'_>,
    r: &JObject<'_>,
    action: &str,
) -> JR<()> {
    let action = e.new_string(action)?;
    let filter = e.new_object(
        "android/content/IntentFilter",
        "(Ljava/lang/String;)V",
        &[JValue::Object(&action)],
    )?;
    let args = [JValue::Object(r), JValue::Object(&filter), JValue::Int(4)];
    if sdk(e)? >= 33 {
        e.call_method(c,"registerReceiver","(Landroid/content/BroadcastReceiver;Landroid/content/IntentFilter;I)Landroid/content/Intent;",&args)?;
    } else {
        e.call_method(c,"registerReceiver","(Landroid/content/BroadcastReceiver;Landroid/content/IntentFilter;)Landroid/content/Intent;",&args[..2])?;
    }
    Ok(())
}
fn create(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<()> {
    protect(e, a)?;
    let api = sdk(e)?;
    if api >= 33 {
        boolean(e, a, "setRecentsScreenshotEnabled", false)?;
    }
    let path = private_root(e, a)?;
    let root = e.new_string(path.to_str().ok_or_else(invalid)?)?;
    set(e, a, "root", "Ljava/lang/String;", &root)?;
    task::handlers(e, a)?;
    let surface = widget(e, "org/harbor/testnet/Surface", a)?;
    set(e, &surface, "activity", ACT, a)?;
    set(e, a, "surface", SURFACE, &surface)?;
    boolean(e, &surface, "setFilterTouchesWhenObscured", true)?;
    boolean(e, &surface, "setFocusable", true)?;
    integer(e, &surface, "setBackgroundColor", 0xff000000u32 as i32)?;
    let receiver = listener(e, "ScreenOff", a)?;
    register(e, a, &receiver, "android.intent.action.SCREEN_OFF")?;
    set(e, a, "screenOff", OFF, &receiver)?;
    let frame = widget(e, "android/widget/FrameLayout", a)?;
    integer(e, &frame, "setBackgroundColor", 0xff000000u32 as i32)?;
    add(e, &frame, &surface, -1, -1)?;
    if api >= 30 {
        let insets = e.new_object("org/harbor/testnet/Insets", "()V", &[])?;
        e.call_method(
            &frame,
            "setOnApplyWindowInsetsListener",
            "(Landroid/view/View$OnApplyWindowInsetsListener;)V",
            &[JValue::Object(&insets)],
        )?;
        let win = object(e, a, "getWindow", "Landroid/view/Window;")?;
        boolean(e, &win, "setDecorFitsSystemWindows", false)?;
    }
    view(e, a, &frame)?;
    if api >= 33 {
        let cb = listener(e, "Back", a)?;
        let dispatcher = object(
            e,
            a,
            "getOnBackInvokedDispatcher",
            "Landroid/window/OnBackInvokedDispatcher;",
        )?;
        e.call_method(
            &dispatcher,
            "registerOnBackInvokedCallback",
            "(ILandroid/window/OnBackInvokedCallback;)V",
            &[JValue::Int(0), JValue::Object(&cb)],
        )?;
    }
    render::init(e, a, path)
}
pub(super) fn stop_timer(e: &mut JNIEnv<'_>, a: &JObject<'_>, field: &str) -> JR<()> {
    let timer = get(e, a, field, RUNNABLE)?;
    if !timer.is_null() {
        let main = get(e, a, "main", HANDLER)?;
        e.call_method(
            &main,
            "removeCallbacks",
            "(Ljava/lang/Runnable;)V",
            &[JValue::Object(&timer)],
        )?;
        reset(e, a, field, RUNNABLE)?;
    }
    Ok(())
}
pub(super) fn arm(
    e: &mut JNIEnv<'_>,
    a: &JObject<'_>,
    field: &str,
    kind: i32,
    delay: i64,
) -> JR<()> {
    stop_timer(e, a, field)?;
    let timer = listener(e, "Timer", a)?;
    assign(e, &timer, "kind", kind)?;
    set(e, a, field, RUNNABLE, &timer)?;
    let handler = get(e, a, "main", HANDLER)?;
    ensure(
        e.call_method(
            &handler,
            "postDelayed",
            "(Ljava/lang/Runnable;J)Z",
            &[JValue::Object(&timer), JValue::Long(delay)],
        )?
        .z()?,
    )
}
fn idle(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<()> {
    if !yes(e, a, "reveal")? && yes(e, a, "active")? {
        arm(e, a, "idle", 0, 120_000)?;
    }
    Ok(())
}
fn lock(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<()> {
    let generation = number(e, a, "epoch")?.wrapping_add(1);
    assign(e, a, "epoch", generation)?;
    // The actual lock is queued ahead of ALL future UI actions. Drop the
    // bitmap now, even if a platform dialog fails to close.
    let result = render::simple(e, a, 5);
    if result.is_err() {
        clear(e);
    }
    render::wipe(e, a)?;
    for name in ["reveal", "picking", "waiting"] {
        flag(e, a, name, false)?;
    }
    reset(e, a, "coinFile", URI)?;
    for timer in ["poll", "idle", "frameTimer"] {
        stop_timer(e, a, timer)?;
    }
    biometry::cancel(e, a)?;
    camera::close(e, a)?;
    dialogs::dismiss(e, a)?;
    if yes(e, a, "active")? && !yes(e, a, "closed")? {
        arm(e, a, "poll", 1, 2500)?;
    }
    result
}
fn back(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<()> {
    if available(e, a)? {
        render::simple(e, a, 4)?;
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Main_created(
    e: JNIEnv,
    a: JObject,
    _state: JObject,
) {
    invoke(e, "activity initialization failed", |e| {
        if create(e, &a).is_err() {
            clear(e);
            flag(e, &a, "closed", true)?;
            void(e, &a, "finishAndRemoveTask")?;
            return Err(invalid());
        }
        Ok(())
    });
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Main_resumed(e: JNIEnv, a: JObject) {
    invoke(e, "resume failed", |e| {
        if yes(e, &a, "closed")? {
            return Ok(());
        }
        flag(e, &a, "active", true)?;
        idle(e, &a)?;
        arm(e, &a, "poll", 1, 2500)?;
        render::simple(e, &a, 10)?;
        worker::resume_permission_start(e, &a)?;
        biometry::resume(e, &a)
    });
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Main_interaction(e: JNIEnv, a: JObject) {
    invoke(e, "inactivity timer failed", |e| idle(e, &a));
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Main_paused(e: JNIEnv, a: JObject) {
    invoke(e, "pause failed", |e| {
        if yes(e, &a, "closed")? {
            return Ok(());
        }
        flag(e, &a, "active", false)?;
        stop_timer(e, &a, "poll")?;
        stop_timer(e, &a, "frameTimer")?;
        if !get(e, &a, "auth", AUTH)?.is_null() || yes(e, &a, "picking")? {
            render::wipe(e, &a)?;
            let code = if yes(e, &a, "picking")? { 16 } else { 5 };
            render::simple(e, &a, code)
        } else {
            lock(e, &a)
        }
    });
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Main_destroyed(e: JNIEnv, a: JObject) {
    invoke(e, "activity close failed", |e| {
        flag(e, &a, "closed", true)?;
        flag(e, &a, "active", false)?;
        worker::cancel_permission_start();
        if !get(e, &a, "render", HANDLER)?.is_null() {
            lock(e, &a)?;
        }
        let receiver = get(e, &a, "screenOff", OFF)?;
        if !receiver.is_null() {
            e.call_method(
                &a,
                "unregisterReceiver",
                "(Landroid/content/BroadcastReceiver;)V",
                &[JValue::Object(&receiver)],
            )?;
        }
        Ok(())
    });
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_ScreenOff_onReceive(
    e: JNIEnv,
    r: JObject,
    _c: JObject,
    _intent: JObject,
) {
    invoke(e, "screen lock failed", |e| {
        let a = get(e, &r, "activity", ACT)?;
        if !yes(e, &a, "closed")? {
            lock(e, &a)?;
        }
        Ok(())
    });
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Main_onBackPressed(e: JNIEnv, a: JObject) {
    invoke(e, "back failed", |e| back(e, &a));
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Back_onBackInvoked(e: JNIEnv, r: JObject) {
    invoke(e, "back failed", |e| {
        let a = get(e, &r, "activity", ACT)?;
        back(e, &a)
    });
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Timer_run(e: JNIEnv, t: JObject) {
    invoke(e, "timer failed", |e| {
        let Some(a) = owner(e, &t)? else {
            return Ok(());
        };
        match number(e, &t, "kind")? {
            0 => lock(e, &a),
            1 if yes(e, &a, "active")? => {
                if available(e, &a)? {
                    render::simple(e, &a, 9)?;
                }
                arm(e, &a, "poll", 1, 2500)
            }
            2 => {
                reset(e, &a, "frameTimer", RUNNABLE)?;
                if available(e, &a)? {
                    render::simple(e, &a, 18)?;
                }
                Ok(())
            }
            3 => render::request(e, &a),
            _ => Ok(()),
        }
    });
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Insets_onApplyWindowInsets(
    e: JNIEnv,
    _r: JObject,
    v: JObject,
    insets: JObject,
) -> jobject {
    let original = insets.as_raw();
    invoke(e, "insets failed", |e| {
        let ty = "android/view/WindowInsets$Type";
        let bars = e.call_static_method(ty, "systemBars", "()I", &[])?.i()?;
        let cutout = e.call_static_method(ty, "displayCutout", "()I", &[])?.i()?;
        let pad = e
            .call_method(
                &insets,
                "getInsets",
                "(I)Landroid/graphics/Insets;",
                &[JValue::Int(bars | cutout)],
            )?
            .l()?;
        let get = |e: &mut JNIEnv<'_>, field: &str| number(e, &pad, field).map(JValue::Int);
        let args = [
            get(e, "left")?,
            get(e, "top")?,
            get(e, "right")?,
            get(e, "bottom")?,
        ];
        e.call_method(&v, "setPadding", "(IIII)V", &args)?;
        Ok(())
    });
    original
}
