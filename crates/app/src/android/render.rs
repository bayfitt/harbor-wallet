//! The single render thread owns Slint, the secret session and each review.
use super::*;
use std::sync::{Arc, atomic::AtomicI64};
struct App {
    ui: View,
    model: Controller,
    frame: Vec<i32>,
}
thread_local! {static APP:RefCell<Option<App>>=const{RefCell::new(None)};}
fn with<T: Default>(f: impl FnOnce(&mut App) -> T) -> T {
    APP.with_borrow_mut(|slot| slot.as_mut().map(f).unwrap_or_default())
}

fn event(code: i32, x: f32, y: f32, mut data: Zeroizing<Vec<u8>>) -> (Effect, bool) {
    with(|app| {
        let before = app.model.screen;
        let mut refresh = true;
        let effect = match code {
            0..=3 => {
                let actions = app.ui.touch(code, x, y);
                refresh = !actions.is_empty();
                actions
                    .first()
                    .map(|id| app.model.act(*id))
                    .unwrap_or_default()
            }
            4 => app.model.act(1),
            5 => {
                app.model.lock();
                app.ui.clear();
                app.frame.zeroize();
                Effect::None
            }
            6 => {
                let input = data;
                if input.len() <= 1_048_576
                    && let Ok(text) = std::str::from_utf8(&input)
                {
                    app.model.answer(text)
                } else {
                    app.model.cancel();
                    app.model.warning = "Invalid input encoding.".into();
                    Effect::None
                }
            }
            7 => {
                app.model.cancel();
                Effect::None
            }
            8 => app.model.imported(std::mem::take(&mut *data)),
            9 => {
                refresh = app.model.changed();
                Effect::None
            }
            10 => {
                app.model.foreground();
                Effect::None
            }
            11 => {
                app.model.cancel();
                app.model.warning =
                    "Cannot read or save this file. Check the file type and size.".into();
                Effect::None
            }
            12 => {
                app.model.message = "File saved.".into();
                Effect::None
            }
            13 => {
                app.model.message = "Copied. Treat clipboard contents as public.".into();
                Effect::None
            }
            14 => {
                let grant = data;
                app.model.biometric(&grant)
            }
            21 => {
                let grant = data;
                app.model.biometric_answer(&grant)
            }
            22 => {
                app.model.message =
                    "Notifications are off. Use Harbor's Stop control to stop this network task."
                        .into();
                Effect::None
            }
            15 => {
                app.model.biometric_state(&data, x > 0.0);
                Effect::None
            }
            16 => {
                app.model.pause_for_picker();
                app.ui.clear();
                app.frame.zeroize();
                Effect::None
            }
            17 => {
                let frame = data;
                app.model.frame_scanned(&frame)
            }
            18 => {
                refresh = app.model.next_frame();
                Effect::None
            }
            20 => {
                app.model.cancel();
                app.model.message = "Camera access granted. Tap Scan again when ready.".into();
                Effect::None
            }
            19 => {
                app.model.cancel();
                app.model.warning =
                    "Camera unavailable. Try a PSBT file or enter the address manually.".into();
                Effect::None
            }
            _ => Effect::None,
        };
        if refresh {
            app.ui
                .show(app.model.page(), before != app.model.screen || code == 5);
        }
        (effect, app.model.pending.is_some())
    })
}

pub(super) fn init(e: &mut JNIEnv<'_>, a: &JObject<'_>, path: PathBuf) -> JR<()> {
    task::on(e, a, "render", move |e, a| {
        let ready = APP.with_borrow_mut(|slot| {
            if let Some(app) = slot.as_mut() {
                app.model.lock();
                app.frame.zeroize();
                app.ui.clear();
                app.ui.show(app.model.page(), true);
            } else {
                let Ok(ui) = View::new() else { return false };
                let model = Controller::new(&path);
                ui.show(model.page(), true);
                *slot = Some(App {
                    ui,
                    model,
                    frame: vec![],
                });
            }
            true
        });
        task::on(e, a, "main", move |e, a| {
            if ready {
                request(e, a)
            } else {
                activity::fail(e, a, "Unable to initialize the wallet.")
            }
        })
    })
}
pub(super) fn take_output() -> Zeroizing<Vec<u8>> {
    with(|app| app.model.take_output())
}
pub(super) fn begin_biometric(op: &str, request: Option<i64>) -> Option<(i64, Arc<AtomicI64>)> {
    with(|app| {
        app.model
            .begin_biometric(op, request)
            .map(|request_id| (request_id, app.model.biometric_start_reservation()))
    })
}
pub(super) fn wait(e: &mut JNIEnv<'_>, a: &JObject<'_>, busy: bool) -> JR<()> {
    flag(e, a, "waiting", busy)?;
    let view = get(e, a, "surface", SURFACE)?;
    void(e, &view, "invalidate")
}
pub(super) fn simple(e: &mut JNIEnv<'_>, a: &JObject<'_>, code: i32) -> JR<()> {
    dispatch(e, a, code, 0., 0., Zeroizing::default())
}
pub(super) fn dispatch(
    e: &mut JNIEnv<'_>,
    a: &JObject<'_>,
    code: i32,
    x: f32,
    y: f32,
    data: Zeroizing<Vec<u8>>,
) -> JR<()> {
    if yes(e, a, "closed")? && code != 5 {
        return Ok(());
    }
    let generation = number(e, a, "epoch")?;
    let waiting = matches!(code, 6 | 8 | 14 | 21);
    if waiting {
        wait(e, a, true)?;
    }
    task::on(e, a, "render", move |e, a| {
        if code != 5 && !valid(e, a, generation)? {
            return Ok(());
        }
        let (effect, prompt_pending) = event(code, x, y, data);
        if code == 5 && yes(e, a, "closed")? {
            return Ok(());
        }
        task::on(e, a, "main", move |e, a| {
            if !valid(e, a, generation)? {
                return Ok(());
            }
            if waiting {
                wait(e, a, false)?;
            }
            if code == 17 && !matches!(effect, Effect::Scan { .. }) {
                camera::close(e, a)?;
            }
            // Keep the password dialog open when the authenticated grant does
            // not match this wallet, so manual password entry remains usable.
            if code == 21 && !prompt_pending {
                dialogs::dismiss(e, a)?;
            }
            let handoff = matches!(&effect, Effect::SelectNetwork);
            let mut handed_off = false;
            if yes(e, a, "active")? {
                if apply(e, a, effect).is_err() {
                    clear(e);
                    flag(e, a, "picking", false)?;
                    simple(e, a, 11)?;
                } else {
                    handed_off = handoff;
                }
            }
            if handed_off { Ok(()) } else { request(e, a) }
        })
    })
}
fn apply(e: &mut JNIEnv<'_>, a: &JObject<'_>, effect: Effect) -> JR<()> {
    match effect {
        Effect::None => Ok(()),
        Effect::Prompt {
            title,
            detail,
            field,
            initial,
            biometric,
            biometric_request,
        } => {
            ensure(biometric == biometric_request.is_some())?;
            dialogs::input(e, a, &title, &detail, &field, &initial, biometric_request)
        }
        Effect::Copy { value } => dialogs::copy(e, a, &value),
        Effect::Save { name } => dialogs::pick(e, a, Some(&name), 0),
        Effect::Load { max } => dialogs::pick(e, a, None, max),
        Effect::Run { job, data } => worker::start(e, a, &job, &Zeroizing::new(data)),
        Effect::Stop { enabled, mobile } => {
            worker::stop(e, a)?;
            worker::schedule(e, a, enabled, mobile)
        }
        Effect::Schedule { enabled, mobile } => worker::schedule(e, a, enabled, mobile),
        Effect::SelectNetwork if UNIFIED => {
            e.call_static_method(
                "org/harbor/testnet/NetworkPicker",
                "openFromSettings",
                "(Landroid/app/Activity;)V",
                &[JValue::Object(a)],
            )?;
            Ok(())
        }
        Effect::SelectNetwork => Err(invalid()),
        Effect::Exit => void(
            e,
            a,
            if UNIFIED {
                "finish"
            } else {
                "finishAndRemoveTask"
            },
        ),
        Effect::Scan { seen } => camera::scan(e, a, seen),
        Effect::Biometric { op } if op == "coins" => dialogs::coins(e, a),
        Effect::Biometric { op } if op == "disable" => biometry::begin(e, a, op, None),
        Effect::Biometric { .. } => Err(invalid()),
        Effect::BiometricRequest { op, request_id } => biometry::begin(e, a, op, Some(request_id)),
    }
}

pub(super) fn density(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<f32> {
    let res = object(e, a, "getResources", "Landroid/content/res/Resources;")?;
    let metrics = object(
        e,
        &res,
        "getDisplayMetrics",
        "Landroid/util/DisplayMetrics;",
    )?;
    e.get_field(metrics, "density", "F")?.f()
}
pub(super) fn wipe(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<()> {
    let view = get(e, a, "surface", SURFACE)?;
    if view.is_null() {
        return Ok(());
    }
    let bitmap = get(e, &view, "bitmap", BITMAP)?;
    if !bitmap.is_null() {
        integer(e, &bitmap, "eraseColor", 0xff000000u32 as i32)?;
    }
    let data = get(e, &view, "data", "[I")?;
    if !data.is_null() && !yes(e, a, "pendingPaint")? {
        erase(e, &data)?;
    }
    reset(e, &view, "data", "[I")?;
    void(e, &view, "invalidate")
}
fn erase(e: &mut JNIEnv<'_>, data: &JObject<'_>) -> JR<()> {
    e.call_static_method(
        "java/util/Arrays",
        "fill",
        "([II)V",
        &[JValue::Object(data), JValue::Int(0)],
    )?;
    Ok(())
}
fn paint(e: &mut JNIEnv<'_>, pixels: &JObject<'_>, width: i32, height: i32, scale: f32) -> i32 {
    APP.with_borrow_mut(|slot| {
        let Some(app) = slot.as_mut() else { return -1 };
        if !app.ui.resize(width as u32, height as u32, scale) {
            return -1;
        }
        let mut flags = 0;
        if app.ui.argb(&mut app.frame) {
            let result = e.set_int_array_region(<&JIntArray>::from(pixels), 0, &app.frame);
            if app.model.sensitive() {
                app.frame.zeroize();
            }
            if result.is_err() {
                clear(e);
                return -1;
            }
            flags |= 1;
        }
        if app.ui.animating() {
            flags |= 2;
        }
        if app.model.sensitive() {
            flags |= 4;
        }
        if app.model.screen == Screen::Reveal {
            flags |= 8;
        }
        if app.model.is_playing() {
            flags |= 16 | (app.model.frame_interval_ms() as i32) << 8;
        }
        flags
    })
}
pub(super) fn show(
    e: &mut JNIEnv<'_>,
    view: &JObject<'_>,
    pixels: &JObject<'_>,
    w: i32,
    h: i32,
) -> JR<()> {
    let mut b = get(e, view, "bitmap", BITMAP)?;
    if b.is_null() || int(e, &b, "getWidth")? != w || int(e, &b, "getHeight")? != h {
        if !b.is_null() {
            integer(e, &b, "eraseColor", 0)?;
        }
        let config = e
            .get_static_field(
                "android/graphics/Bitmap$Config",
                "ARGB_8888",
                "Landroid/graphics/Bitmap$Config;",
            )?
            .l()?;
        b = e
            .call_static_method(
                "android/graphics/Bitmap",
                "createBitmap",
                "(IILandroid/graphics/Bitmap$Config;)Landroid/graphics/Bitmap;",
                &[JValue::Int(w), JValue::Int(h), JValue::Object(&config)],
            )?
            .l()?;
        set(e, view, "bitmap", BITMAP, &b)?;
    }
    let i = JValue::Int;
    e.call_method(
        &b,
        "setPixels",
        "([IIIIIII)V",
        &[JValue::Object(pixels), i(0), i(w), i(0), i(0), i(w), i(h)],
    )?;
    if e.is_instance_of(view, "android/view/View")? {
        void(e, view, "invalidate")?;
    }
    Ok(())
}
pub(super) fn request(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<()> {
    if yes(e, a, "closed")? || !yes(e, a, "active")? {
        return Ok(());
    }
    if yes(e, a, "pendingPaint")? {
        return flag(e, a, "paintAgain", true);
    }
    let surface = get(e, a, "surface", SURFACE)?;
    let (w, h) = (
        int(e, &surface, "getWidth")?,
        int(e, &surface, "getHeight")?,
    );
    if w < 1 || h < 1 {
        return Ok(());
    }
    let Some(length) = w.checked_mul(h).filter(|&n| n <= 10_000_000) else {
        return activity::fail(e, a, "Display resolution exceeds the current size limit.");
    };
    let scale = density(e, a)?;
    let generation = number(e, a, "epoch")?;
    let mut pixels = JIntArray::from(get(e, &surface, "data", "[I")?);
    if pixels.is_null() || e.get_array_length(&pixels)? != length {
        if !pixels.is_null() {
            erase(e, &pixels)?;
        }
        pixels = e.new_int_array(length)?;
        set(e, &surface, "data", "[I", &pixels)?;
    }
    let pixels = e.new_global_ref(pixels)?;
    flag(e, a, "paintAgain", false)?;
    flag(e, a, "pendingPaint", true)?;
    task::on(e, a, "render", move |e, a| {
        let flags = paint(e, pixels.as_obj(), w, h, scale);
        task::on(e, a, "main", move |e, a| {
            flag(e, a, "pendingPaint", false)?;
            let surface = get(e, a, "surface", SURFACE)?;
            if !valid(e, a, generation)?
                || !yes(e, a, "active")?
                || w != int(e, &surface, "getWidth")?
                || h != int(e, &surface, "getHeight")?
            {
                erase(e, pixels.as_obj())?;
                return request(e, a);
            }
            if flags < 0 {
                return activity::fail(e, a, "Unable to render the wallet.");
            }
            let displayed = if flags & 1 != 0 {
                show(e, &surface, pixels.as_obj(), w, h)
            } else {
                Ok(())
            };
            if flags & 4 != 0 {
                if displayed.is_err() {
                    clear(e);
                }
                erase(e, pixels.as_obj())?;
            }
            displayed?;
            let reveal = flags & 8 != 0;
            if reveal != yes(e, a, "reveal")? {
                flag(e, a, "reveal", reveal)?;
                activity::arm(e, a, "idle", 0, if reveal { 30_000 } else { 120_000 })?;
            }
            if flags & 16 != 0 {
                if get(e, a, "frameTimer", RUNNABLE)?.is_null() {
                    activity::arm(e, a, "frameTimer", 2, i64::from(flags >> 8))?;
                }
            } else {
                activity::stop_timer(e, a, "frameTimer")?;
            }
            if yes(e, a, "paintAgain")? || flags & 2 != 0 {
                let timer = listener(e, "Timer", a)?;
                assign(e, &timer, "kind", 3)?;
                e.call_method(
                    &surface,
                    "postOnAnimation",
                    "(Ljava/lang/Runnable;)V",
                    &[JValue::Object(&timer)],
                )?;
            }
            Ok(())
        })
    })
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Surface_onSizeChanged(
    e: JNIEnv,
    v: JObject,
    _: jint,
    _: jint,
    _: jint,
    _: jint,
) {
    invoke(e, "surface resize failed", |e| {
        let a = get(e, &v, "activity", ACT)?;
        request(e, &a)
    });
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Surface_onDraw(
    e: JNIEnv,
    v: JObject,
    canvas: JObject,
) {
    invoke(e, "draw failed", |e| {
        let a = get(e, &v, "activity", ACT)?;
        let bitmap = get(e, &v, "bitmap", BITMAP)?;
        if yes(e, &a, "active")? && !bitmap.is_null() {
            e.call_method(
                &canvas,
                "drawBitmap",
                "(Landroid/graphics/Bitmap;FFLandroid/graphics/Paint;)V",
                &[
                    JValue::Object(&bitmap),
                    JValue::Float(0.),
                    JValue::Float(0.),
                    JValue::Object(&JObject::null()),
                ],
            )?;
        }
        if yes(e, &a, "waiting")? {
            integer(e, &canvas, "drawColor", 0xe000_0000u32 as i32)?;
            let paint = e.new_object("android/graphics/Paint", "(I)V", &[JValue::Int(1)])?;
            let size = 18. * density(e, &a)?;
            e.call_method(&paint, "setTextSize", "(F)V", &[JValue::Float(size)])?;
            integer(e, &paint, "setColor", -1)?;
            let center = e
                .get_static_field(
                    "android/graphics/Paint$Align",
                    "CENTER",
                    "Landroid/graphics/Paint$Align;",
                )?
                .l()?;
            e.call_method(
                &paint,
                "setTextAlign",
                "(Landroid/graphics/Paint$Align;)V",
                &[JValue::Object(&center)],
            )?;
            let msg = e.new_string("Working securely…")?;
            let (x, y) = (
                int(e, &v, "getWidth")? as f32 / 2.,
                int(e, &v, "getHeight")? as f32 / 2.,
            );
            e.call_method(
                &canvas,
                "drawText",
                "(Ljava/lang/String;FFLandroid/graphics/Paint;)V",
                &[
                    JValue::Object(&msg),
                    JValue::Float(x),
                    JValue::Float(y),
                    JValue::Object(&paint),
                ],
            )?;
        }
        Ok(())
    });
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Surface_onTouchEvent(
    e: JNIEnv,
    v: JObject,
    motion: JObject,
) -> jboolean {
    invoke(e, "touch rejected", |e| {
        let a = get(e, &v, "activity", ACT)?;
        if activity::available(e, &a)? {
            let kind = int(e, &motion, "getActionMasked")?;
            if int(e, &motion, "getFlags")? & 3 != 0 || int(e, &motion, "getPointerCount")? != 1 {
                simple(e, &a, 3)?;
            } else if (0..=3).contains(&kind) {
                let x = e.call_method(&motion, "getX", "()F", &[])?.f()?;
                let y = e.call_method(&motion, "getY", "()F", &[])?.f()?;
                dispatch(e, &a, kind, x, y, Zeroizing::default())?;
            }
        }
        Ok(1)
    })
}

pub(super) fn import_coins(folder: &Path, file: std::fs::File) -> bool {
    with(|app| {
        match app.model.session().and_then(|s| {
            if s.root() != folder {
                return Err(crate::model::Invalid("Wallet directory mismatch."));
            }
            engine::import_coins(s, file)?;
            Ok(())
        }) {
            Ok(()) => app.model.message = "Signed UTXO set verified and imported.".into(),
            Err(error) => app.model.warning = error.to_string(),
        }
        app.model.importing = None;
        app.ui.show(app.model.page(), true);
        true
    })
}
