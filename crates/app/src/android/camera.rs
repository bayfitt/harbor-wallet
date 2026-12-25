//! Camera2 with an in-memory Y plane. No camera intent, file, screenshot,
//! remote scanner or external application ever sees the frame. Limit one
//! in-flight decode and only send a bounded luminance preview to the UI.
use super::*;
use jni::objects::JObjectArray;
const CAMERA: &str = "Landroid/hardware/camera2/CameraDevice;";
const READER: &str = "Landroid/media/ImageReader;";
const IMAGE: &str = "Landroid/widget/ImageView;";
const TEXT: &str = "Landroid/widget/TextView;";
const PERMISSION: &str = "android.permission.CAMERA";
const REQUEST: i32 = 740;
const YUV: i32 = 35;
static DECODER: OnceLock<GlobalRef> = OnceLock::new();

pub(super) fn close(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<()> {
    let lens = get(e, a, "camera", LENS)?;
    if lens.is_null() {
        return Ok(());
    }
    reset(e, a, "camera", LENS)?;
    for (name, sig) in [("device", CAMERA), ("reader", READER)] {
        let item = get(e, &lens, name, sig)?;
        if !item.is_null() {
            if void(e, &item, "close").is_err() {
                clear(e);
            }
            reset(e, &lens, name, sig)?;
        }
    }
    let bitmap = get(e, &lens, "bitmap", BITMAP)?;
    if !bitmap.is_null() {
        integer(e, &bitmap, "eraseColor", 0)?;
        reset(e, &lens, "bitmap", BITMAP)?;
    }
    reset(e, &lens, "preview", IMAGE)?;
    dialogs::dismiss(e, a)
}
fn current<'a>(e: &mut JNIEnv<'a>, lens: &JObject<'_>) -> JR<Option<JObject<'a>>> {
    let Some(a) = owner(e, lens)? else {
        return Ok(None);
    };
    let live = get(e, &a, "camera", LENS)?;
    Ok((yes(e, &a, "active")? && e.is_same_object(live, lens)?).then_some(a))
}
fn abort(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<()> {
    clear(e);
    close(e, a)?;
    render::simple(e, a, 19)
}
fn permission(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<bool> {
    let name = e.new_string(PERMISSION)?;
    Ok(e.call_method(
        a,
        "checkSelfPermission",
        "(Ljava/lang/String;)I",
        &[JValue::Object(&name)],
    )?
    .i()?
        == 0)
}
pub(super) fn scan(e: &mut JNIEnv<'_>, a: &JObject<'_>, seen: usize) -> JR<()> {
    if !permission(e, a)? {
        let name = e.new_string(PERMISSION)?;
        let permissions = e.new_object_array(1, "java/lang/String", &name)?;
        flag(e, a, "permission", true)?;
        e.call_method(
            a,
            "requestPermissions",
            "([Ljava/lang/String;I)V",
            &[JValue::Object(&permissions), JValue::Int(REQUEST)],
        )?;
        return Ok(());
    }
    let lens = get(e, a, "camera", LENS)?;
    if !lens.is_null() {
        flag(e, &lens, "busy", false)?;
        let label = get(e, &lens, "text", TEXT)?;
        activity::label(e, &label, &format!("Read {seen} frames · Keep scanning"))?;
        return Ok(());
    }
    if seen != 0 {
        return render::simple(e, a, 7);
    }
    if open(e, a).is_err() {
        abort(e, a)?;
    }
    Ok(())
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Main_permissionResult(
    e: JNIEnv,
    a: JObject,
    code: jint,
    _names: JObject,
    _results: JObject,
) {
    invoke(e, "camera permission failed", |e| {
        if worker::notification_permission_result(e, &a, code)? {
            return Ok(());
        }
        if code == REQUEST && yes(e, &a, "permission")? {
            flag(e, &a, "permission", false)?;
            let status = if permission(e, &a)? { 20 } else { 19 };
            render::simple(e, &a, status)?;
        }
        Ok(())
    });
}
fn characteristic<'a>(e: &mut JNIEnv<'a>, info: &JObject<'_>, name: &str) -> JR<JObject<'a>> {
    let key = e
        .get_static_field(
            "android/hardware/camera2/CameraCharacteristics",
            name,
            "Landroid/hardware/camera2/CameraCharacteristics$Key;",
        )?
        .l()?;
    e.call_method(
        info,
        "get",
        "(Landroid/hardware/camera2/CameraCharacteristics$Key;)Ljava/lang/Object;",
        &[JValue::Object(&key)],
    )?
    .l()
}
struct Sensor {
    id: String,
    w: i32,
    h: i32,
    angle: i32,
    rear: bool,
}
fn select(e: &mut JNIEnv<'_>, manager: &JObject<'_>) -> JR<Sensor> {
    let cameras = JObjectArray::from(object(
        e,
        manager,
        "getCameraIdList",
        "[Ljava/lang/String;",
    )?);
    let mut best = None;
    for i in 0..e.get_array_length(&cameras)?.min(12) {
        let name = e.get_object_array_element(&cameras, i)?;
        let info = e
            .call_method(
                manager,
                "getCameraCharacteristics",
                "(Ljava/lang/String;)Landroid/hardware/camera2/CameraCharacteristics;",
                &[JValue::Object(&name)],
            )?
            .l()?;
        let facing = characteristic(e, &info, "LENS_FACING")?;
        let rear = int(e, &facing, "intValue")? == 1;
        let orientation = characteristic(e, &info, "SENSOR_ORIENTATION")?;
        let angle = int(e, &orientation, "intValue")?;
        let map = characteristic(e, &info, "SCALER_STREAM_CONFIGURATION_MAP")?;
        if map.is_null() {
            continue;
        }
        let sizes = JObjectArray::from(
            e.call_method(
                &map,
                "getOutputSizes",
                "(I)[Landroid/util/Size;",
                &[JValue::Int(YUV)],
            )?
            .l()?,
        );
        if sizes.is_null() {
            continue;
        }
        let id = text(e, name)?;
        for j in 0..e.get_array_length(&sizes)?.min(128) {
            let item = e.get_object_array_element(&sizes, j)?;
            let size = e.auto_local(item);
            let (w, h) = (int(e, &size, "getWidth")?, int(e, &size, "getHeight")?);
            if !(240..=1280).contains(&w) || !(240..=1280).contains(&h) || w * h > 1280 * 960 {
                continue;
            }
            let score = (rear, w.min(h), w * h);
            if best
                .as_ref()
                .is_none_or(|s: &Sensor| score > (s.rear, s.w.min(s.h), s.w * s.h))
            {
                best = Some(Sensor {
                    id: id.clone(),
                    w,
                    h,
                    angle,
                    rear,
                });
            }
        }
    }
    best.ok_or_else(invalid)
}
fn open(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<()> {
    if DECODER.get().is_none() {
        let _ = DECODER.set(task::thread(e, "HarborQR")?);
    }
    let manager = service(e, a, "camera")?;
    let sensor = select(e, &manager)?;
    let lens = listener(e, "Lens", a)?;
    set(e, a, "camera", LENS, &lens)?;
    let wm = service(e, a, "window")?;
    let display = object(e, &wm, "getDefaultDisplay", "Landroid/view/Display;")?;
    let rotation = int(e, &display, "getRotation")? * 90;
    assign(
        e,
        &lens,
        "deviceAngle",
        (sensor.angle - rotation).rem_euclid(360),
    )?;
    let reader = e
        .call_static_method(
            "android/media/ImageReader",
            "newInstance",
            "(IIII)Landroid/media/ImageReader;",
            &[
                JValue::Int(sensor.w),
                JValue::Int(sensor.h),
                JValue::Int(YUV),
                JValue::Int(3),
            ],
        )?
        .l()?;
    set(e, &lens, "reader", READER, &reader)?;
    let main = get(e, a, "main", HANDLER)?;
    e.call_method(
        &reader,
        "setOnImageAvailableListener",
        "(Landroid/media/ImageReader$OnImageAvailableListener;Landroid/os/Handler;)V",
        &[JValue::Object(&lens), JValue::Object(&main)],
    )?;
    let column = widget(e, "android/widget/LinearLayout", a)?;
    integer(e, &column, "setOrientation", 1)?;
    let photo = widget(e, "android/widget/ImageView", a)?;
    integer(e, &photo, "setBackgroundColor", 0xff000000u32 as i32)?;
    let label = widget(e, "android/widget/TextView", a)?;
    activity::label(
        e,
        &label,
        "Center one QR code. Keep animated codes in view.",
    )?;
    integer(e, &label, "setGravity", 17)?;
    set(e, &lens, "preview", IMAGE, &photo)?;
    set(e, &lens, "text", TEXT, &label)?;
    let density = render::density(e, a)?;
    activity::add(e, &column, &photo, -1, (245. * density) as i32)?;
    activity::add(e, &column, &label, -1, (62. * density) as i32)?;
    let d = dialogs::builder(
        e,
        a,
        "Scan QR code",
        "Images are processed on this phone.",
        &column,
        false,
    )?;
    void(e, &d, "show")?;
    let id = e.new_string(sensor.id)?;
    e.call_method(manager,"openCamera","(Ljava/lang/String;Landroid/hardware/camera2/CameraDevice$StateCallback;Landroid/os/Handler;)V",
        &[JValue::Object(&id),JValue::Object(&lens),JValue::Object(&main)])?;
    Ok(())
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Lens_onOpened(
    e: JNIEnv,
    lens: JObject,
    device: JObject,
) {
    invoke(e, "camera session failed", |e| {
        let Some(a) = current(e, &lens)? else {
            return void(e, &device, "close");
        };
        set(e, &lens, "device", CAMERA, &device)?;
        let reader = get(e, &lens, "reader", READER)?;
        let surface = object(e, &reader, "getSurface", "Landroid/view/Surface;")?;
        let surfaces = e
            .call_static_method(
                "java/util/Collections",
                "singletonList",
                "(Ljava/lang/Object;)Ljava/util/List;",
                &[JValue::Object(&surface)],
            )?
            .l()?;
        let state = e.new_object("org/harbor/testnet/Capture", "()V", &[])?;
        set(e, &state, "lens", LENS, &lens)?;
        let main = get(e, &a, "main", HANDLER)?;
        if e.call_method(&device,"createCaptureSession","(Ljava/util/List;Landroid/hardware/camera2/CameraCaptureSession$StateCallback;Landroid/os/Handler;)V",
            &[JValue::Object(&surfaces),JValue::Object(&state),JValue::Object(&main)]).is_err(){
            abort(e,&a)?;
        }
        Ok(())
    });
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Capture_onConfigured(
    e: JNIEnv,
    state: JObject,
    session: JObject,
) {
    invoke(e, "camera configuration failed", |e| {
        let lens = get(e, &state, "lens", LENS)?;
        let Some(a) = current(e, &lens)? else {
            return void(e, &session, "close");
        };
        let device = get(e, &lens, "device", CAMERA)?;
        let reader = get(e, &lens, "reader", READER)?;
        let surface = object(e, &reader, "getSurface", "Landroid/view/Surface;")?;
        let builder = e
            .call_method(
                &device,
                "createCaptureRequest",
                "(I)Landroid/hardware/camera2/CaptureRequest$Builder;",
                &[JValue::Int(1)],
            )?
            .l()?;
        e.call_method(
            &builder,
            "addTarget",
            "(Landroid/view/Surface;)V",
            &[JValue::Object(&surface)],
        )?;
        let request = object(
            e,
            &builder,
            "build",
            "Landroid/hardware/camera2/CaptureRequest;",
        )?;
        let main = get(e, &a, "main", HANDLER)?;
        if e.call_method(&session,"setRepeatingRequest",concat!("(Landroid/hardware/camera2/CaptureRequest;",
            "Landroid/hardware/camera2/CameraCaptureSession$CaptureCallback;Landroid/os/Handler;)I"),
            &[JValue::Object(&request),JValue::Object(&JObject::null()),JValue::Object(&main)]).is_err(){abort(e,&a)?;}
        Ok(())
    });
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Capture_onConfigureFailed(
    e: JNIEnv,
    cb: JObject,
    _session: JObject,
) {
    invoke(e, "camera preview unavailable", |e| {
        let lens = get(e, &cb, "lens", LENS)?;
        if let Some(a) = current(e, &lens)? {
            abort(e, &a)?;
        }
        Ok(())
    });
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Lens_onDisconnected(
    e: JNIEnv,
    lens: JObject,
    device: JObject,
) {
    invoke(e, "camera disconnected", |e| {
        void(e, &device, "close")?;
        if let Some(a) = current(e, &lens)? {
            abort(e, &a)?;
        }
        Ok(())
    });
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Lens_onError(
    e: JNIEnv,
    lens: JObject,
    device: JObject,
    _code: jint,
) {
    Java_org_harbor_testnet_Lens_onDisconnected(e, lens, device);
}

struct Plane {
    w: usize,
    h: usize,
    bytes: Zeroizing<Vec<u8>>,
}
fn unpack(w: usize, h: usize, row: usize, step: usize, source: &[i8]) -> Option<Plane> {
    if !(64..=1280).contains(&w)
        || !(64..=1280).contains(&h)
        || w * h > 1280 * 960
        || !(1..=4).contains(&step)
        || row < (w - 1) * step + 1
        || row > 8192
        || source.len() < (h - 1) * row + (w - 1) * step + 1
    {
        return None;
    }
    let mut pixels = Zeroizing::new(Vec::with_capacity(w * h));
    for y in 0..h {
        let line = &source[y * row..];
        pixels.extend((0..w).map(|x| line[x * step] as u8));
    }
    Some(Plane {
        w,
        h,
        bytes: pixels,
    })
}
fn luminance(e: &mut JNIEnv<'_>, photo: &JObject<'_>) -> JR<Plane> {
    let w = int(e, photo, "getWidth")?;
    let h = int(e, photo, "getHeight")?;
    let planes = JObjectArray::from(object(
        e,
        photo,
        "getPlanes",
        "[Landroid/media/Image$Plane;",
    )?);
    let y = e.get_object_array_element(&planes, 0)?;
    let buffer = object(e, &y, "getBuffer", "Ljava/nio/ByteBuffer;")?;
    let row = int(e, &y, "getRowStride")?;
    let step = int(e, &y, "getPixelStride")?;
    let n = int(e, &buffer, "remaining")?;
    ensure((1..=5_242_880).contains(&n))?;
    let array = e.new_byte_array(n)?;
    let mut bytes = Zeroizing::new(vec![0i8; n as usize]);
    let result = e
        .call_method(
            buffer,
            "get",
            "([B)Ljava/nio/ByteBuffer;",
            &[JValue::Object(&array)],
        )
        .and_then(|_| e.get_byte_array_region(&array, 0, &mut bytes));
    if result.is_err() {
        clear(e);
    }
    wipe_bytes(e, &array)?;
    result?;
    unpack(w as usize, h as usize, row as usize, step as usize, &bytes).ok_or_else(invalid)
}
fn preview(p: &Plane, angle: i32) -> (i32, i32, Zeroizing<Vec<i32>>) {
    let f = p.w.max(p.h).div_ceil(360);
    let (w, h) = (p.w / f, p.h / f);
    let mut luma = Zeroizing::new(vec![0i32; w * h]);
    for y in 0..h {
        for x in 0..w {
            let byte = p.bytes[(y * p.w + x) * f];
            let index = match angle {
                90 => x * h + (h - 1 - y),
                180 => (h - 1 - y) * w + (w - 1 - x),
                270 => (w - 1 - x) * h + y,
                _ => y * w + x,
            };
            luma[index] = i32::from_be_bytes([255, byte, byte, byte]);
        }
    }
    if angle == 90 || angle == 270 {
        (h as i32, w as i32, luma)
    } else {
        (w as i32, h as i32, luma)
    }
}
fn frame(e: &mut JNIEnv<'_>, a: &JObject<'_>, lens: &JObject<'_>, photo: &JObject<'_>) -> JR<()> {
    if yes(e, lens, "busy")? {
        return Ok(());
    }
    let now = e
        .call_static_method("android/os/SystemClock", "elapsedRealtime", "()J", &[])?
        .j()?;
    if now.saturating_sub(e.get_field(lens, "lastFrame", "J")?.j()?) < 85 {
        return Ok(());
    }
    e.set_field(lens, "lastFrame", "J", JValue::Long(now))?;
    let plane = luminance(e, photo)?;
    let angle = number(e, lens, "deviceAngle")?;
    flag(e, lens, "busy", true)?;
    let handler = get(e, a, "main", HANDLER)?;
    let main = e.new_global_ref(handler)?;
    let lens = e.new_global_ref(lens)?;
    task::post(e, DECODER.get().ok_or_else(invalid)?.as_obj(), move |e| {
        let (w, h, pic) = preview(&plane, angle);
        let scan = catch_unwind(AssertUnwindSafe(|| {
            airgap::decode(plane.w, plane.h, &plane.bytes)
        }))
        .unwrap_or_default()
        .map(Zeroizing::new);
        task::post(e, main.as_obj(), move |e| {
            let lens = lens.as_obj();
            let Some(a) = current(e, lens)? else {
                return Ok(());
            };
            flag(e, lens, "busy", false)?;
            let pixels = e.new_int_array(w * h)?;
            e.set_int_array_region(&pixels, 0, &pic)?;
            let displayed = render::show(e, lens, &pixels, w, h);
            if displayed.is_err() {
                clear(e);
            }
            e.call_static_method(
                "java/util/Arrays",
                "fill",
                "([II)V",
                &[JValue::Object(&pixels), JValue::Int(0)],
            )?;
            displayed?;
            let photo = get(e, lens, "preview", IMAGE)?;
            let bitmap = get(e, lens, "bitmap", BITMAP)?;
            e.call_method(
                &photo,
                "setImageBitmap",
                "(Landroid/graphics/Bitmap;)V",
                &[JValue::Object(&bitmap)],
            )?;
            if let Some(value) = scan {
                // Pause recognition until the controller has decided whether
                // it needs more parts. A final scan closes the whole session.
                flag(e, lens, "busy", true)?;
                render::dispatch(e, &a, 17, 0., 0., value)?;
            }
            Ok(())
        })
    })
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Lens_onImageAvailable(
    e: JNIEnv,
    lens: JObject,
    reader: JObject,
) {
    invoke(e, "camera frame unavailable", |e| {
        let Some(a) = current(e, &lens)? else {
            return Ok(());
        };
        let image = object(e, &reader, "acquireLatestImage", "Landroid/media/Image;")?;
        if image.is_null() {
            return Ok(());
        }
        let result = frame(e, &a, &lens, &image);
        if result.is_err() {
            clear(e);
        }
        void(e, &image, "close")?;
        if result.is_err() {
            abort(e, &a)?
        }
        Ok(())
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn camera_stride_rotation_and_truncation() {
        let mut bytes = vec![0i8; 140 * 96];
        for y in 0..96 {
            for x in 0..64 {
                bytes[y * 140 + x * 2] = (x + y) as i8;
                bytes[y * 140 + x * 2 + 1] = 127;
            }
        }
        let n = 95 * 140 + 63 * 2 + 1;
        let p = unpack(64, 96, 140, 2, &bytes[..n]).unwrap();
        assert!(unpack(64, 96, 140, 2, &bytes[..n - 1]).is_none());
        assert!(unpack(64, 96, 124, 2, &bytes).is_none());
        assert!(unpack(64, 96, usize::MAX, 2, &bytes).is_none());
        assert!(unpack(usize::MAX, 96, 128, 1, &bytes).is_none());
        for (rot, c0) in [(0, 0), (90, 95), (180, 158), (270, 63)] {
            let (w, h, pixels) = preview(&p, rot);
            assert_eq!(w * h, 64 * 96);
            assert_eq!(w, if rot % 180 == 0 { 64 } else { 96 });
            assert_eq!(pixels[0], i32::from_be_bytes([255, c0, c0, c0]));
        }
    }
}
