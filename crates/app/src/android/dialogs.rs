//! Android keyboard, clipboard and Storage Access Framework. Read private
//! text via a temporary UTF-16 array, never an immutable Java String.
use super::*;
const BUILDER: &str = "Landroid/app/AlertDialog$Builder;";
const LOAD: i32 = 701;
const SAVE: i32 = 702;

pub(super) fn builder<'a>(
    e: &mut JNIEnv<'a>,
    a: &JObject<'_>,
    title: &str,
    detail: &str,
    view: &JObject<'_>,
    positive: bool,
) -> JR<JObject<'a>> {
    let builder = widget(e, "android/app/AlertDialog$Builder", a)?;
    let callback = listener(e, "Input", a)?;
    for (method, words) in [("setTitle", title), ("setMessage", detail)] {
        let msg = e.new_string(words)?;
        e.call_method(
            &builder,
            method,
            format!("(Ljava/lang/CharSequence;){BUILDER}"),
            &[JValue::Object(&msg)],
        )?;
    }
    e.call_method(
        &builder,
        "setView",
        format!("(Landroid/view/View;){BUILDER}"),
        &[JValue::Object(view)],
    )?;
    for (method, words) in [
        ("setNegativeButton", "Cancel"),
        ("setPositiveButton", "Continue"),
    ] {
        if !positive && method == "setPositiveButton" {
            continue;
        }
        let msg = e.new_string(words)?;
        e.call_method(&builder,method,format!("(Ljava/lang/CharSequence;Landroid/content/DialogInterface$OnClickListener;){BUILDER}"),&[JValue::Object(&msg),JValue::Object(&callback)])?;
    }
    let dialog = object(e, &builder, "create", DIALOG)?;
    for name in ["Cancel", "Dismiss"] {
        e.call_method(
            &dialog,
            format!("setOn{name}Listener"),
            format!("(Landroid/content/DialogInterface$On{name}Listener;)V"),
            &[JValue::Object(&callback)],
        )?;
    }
    boolean(e, &dialog, "setCanceledOnTouchOutside", false)?;
    activity::protect(e, &dialog)?;
    set(e, a, "dialog", DIALOG, &dialog)?;
    Ok(dialog)
}
pub(super) fn input(
    e: &mut JNIEnv<'_>,
    a: &JObject<'_>,
    title: &str,
    detail: &str,
    field: &str,
    initial: &str,
    biometric_request: Option<i64>,
) -> JR<()> {
    if !get(e, a, "dialog", DIALOG)?.is_null() {
        biometry::cancel(e, a)?;
        dismiss(e, a)?;
    }
    let edit = widget(e, "android/widget/EditText", a)?;
    let invitation = field == "invitation";
    let secret = matches!(field, "password" | "words" | "invitation");
    let mut kind = match field {
        "number" => 2,
        "decimal" => 0x2002,
        _ => 0x80001,
    };
    if secret {
        kind |= 0x80;
        ensure(initial.is_empty())?;
    }
    if matches!(field, "long" | "words") {
        kind |= 0x20000;
    }
    integer(e, &edit, "setInputType", kind)?;
    boolean(e, &edit, "setSaveEnabled", false)?;
    boolean(e, &edit, "setLongClickable", !secret || invitation)?;
    boolean(e, &edit, "setTextIsSelectable", false)?;
    boolean(e, &edit, "setFilterTouchesWhenObscured", true)?;
    integer(e, &edit, "setImportantForAutofill", 8)?;
    if sdk(e)? >= 29 {
        integer(e, &edit, "setImportantForContentCapture", 8)?;
    }
    integer(e, &edit, "setImeOptions", 0x0300_0000)?;
    let limit = if invitation {
        4096
    } else if field == "password" {
        wallet_keys::MAX_WALLET_PASSWORD_BYTES as i32
    } else if secret {
        1024
    } else {
        65536
    };
    let filter = e.new_object(
        "android/text/InputFilter$LengthFilter",
        "(I)V",
        &[JValue::Int(limit)],
    )?;
    let array = e.new_object_array(1, "android/text/InputFilter", &filter)?;
    e.call_method(
        &edit,
        "setFilters",
        "([Landroid/text/InputFilter;)V",
        &[JValue::Object(&array)],
    )?;
    integer(e, &edit, "setMaxLines", if field == "long" { 6 } else { 3 })?;
    if !initial.is_empty() {
        activity::label(e, &edit, initial)?;
        let end = int(e, &edit, "length")?;
        integer(e, &edit, "setSelection", end)?;
    }
    let frame = widget(e, "android/widget/LinearLayout", a)?;
    integer(e, &frame, "setOrientation", 1)?;
    let pad = (20. * render::density(e, a)?).round() as i32;
    let i = JValue::Int;
    e.call_method(
        &frame,
        "setPadding",
        "(IIII)V",
        &[i(pad), i(pad / 2), i(pad), i(0)],
    )?;
    activity::add(e, &frame, &edit, -1, -2)?;
    if let Some(request_id) = biometric_request {
        let button = widget(e, "android/widget/Button", a)?;
        activity::label(e, &button, "Use phone authentication")?;
        boolean(e, &button, "setFilterTouchesWhenObscured", true)?;
        let tag = e
            .call_static_method(
                "java/lang/Long",
                "valueOf",
                "(J)Ljava/lang/Long;",
                &[JValue::Long(request_id)],
            )?
            .l()?;
        e.call_method(
            &button,
            "setTag",
            "(Ljava/lang/Object;)V",
            &[JValue::Object(&tag)],
        )?;
        let callback = listener(e, "BioAction", a)?;
        e.call_method(
            &button,
            "setOnClickListener",
            "(Landroid/view/View$OnClickListener;)V",
            &[JValue::Object(&callback)],
        )?;
        activity::add(e, &frame, &button, -1, -2)?;
    }
    let dialog = builder(e, a, title, detail, &frame, true)?;
    set(e, a, "editor", EDITOR, &edit)?;
    let win = object(e, &dialog, "getWindow", "Landroid/view/Window;")?;
    integer(e, &win, "setSoftInputMode", 5)?;
    void(e, &dialog, "show")?;
    e.call_method(&edit, "requestFocus", "()Z", &[])?;
    let button = e
        .call_method(&dialog, "getButton", "(I)Landroid/widget/Button;", &[i(-1)])?
        .l()?;
    boolean(e, &button, "setFilterTouchesWhenObscured", true)
}
fn wipe_editor(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<()> {
    let edit = get(e, a, "editor", EDITOR)?;
    if !edit.is_null() {
        let chars = object(e, &edit, "getText", "Landroid/text/Editable;")?;
        void(e, &chars, "clear")?;
        reset(e, a, "editor", EDITOR)?;
    }
    Ok(())
}
pub(super) fn dismiss(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<()> {
    wipe_editor(e, a)?;
    let d = get(e, a, "dialog", DIALOG)?;
    if !d.is_null() {
        reset(e, a, "dialog", DIALOG)?;
        void(e, &d, "dismiss")?;
    }
    Ok(())
}
fn extract(e: &mut JNIEnv<'_>, edit: &JObject<'_>) -> JR<Zeroizing<Vec<u8>>> {
    let editable = object(e, edit, "getText", "Landroid/text/Editable;")?;
    let len = int(e, &editable, "length")?;
    ensure((0..=65536).contains(&len))?;
    let bytes = e.new_char_array(len)?;
    let mut raw = Zeroizing::new(vec![0u16; len as usize]);
    let r = (|| {
        e.call_method(
            &editable,
            "getChars",
            "(II[CI)V",
            &[
                JValue::Int(0),
                JValue::Int(len),
                JValue::Object(&bytes),
                JValue::Int(0),
            ],
        )?;
        e.get_char_array_region(&bytes, 0, &mut raw)
    })();
    if r.is_err() {
        clear(e);
    }
    e.call_static_method(
        "java/util/Arrays",
        "fill",
        "([CC)V",
        &[JValue::Object(&bytes), JValue::Char(0)],
    )?;
    void(e, &editable, "clear")?;
    r?;
    let mut encoded = Zeroizing::new(Vec::with_capacity(raw.len() * 3));
    for scalar in char::decode_utf16(raw.iter().copied()) {
        let mut buf = Zeroizing::new([0; 4]);
        encoded.extend_from_slice(
            scalar
                .map_err(|_| invalid())?
                .encode_utf8(&mut *buf)
                .as_bytes(),
        );
    }
    Ok(encoded)
}
fn handle(e: &mut JNIEnv<'_>, cb: &JObject<'_>, d: &JObject<'_>, button: i32) -> JR<()> {
    let Some(a) = owner(e, cb)? else {
        return Ok(());
    };
    let current = get(e, &a, "dialog", DIALOG)?;
    if !e.is_same_object(&current, d)? {
        return Ok(());
    }
    let editor = get(e, &a, "editor", EDITOR)?;
    if button == -1 && !editor.is_null() {
        let value = extract(e, &editor);
        if value.is_err() {
            clear(e);
        }
        biometry::cancel(e, &a)?;
        dismiss(e, &a)?;
        if let Ok(data) = value {
            return render::dispatch(e, &a, 6, 0., 0., data);
        }
    }
    biometry::cancel(e, &a)?;
    camera::close(e, &a)?;
    dismiss(e, &a)?;
    render::simple(e, &a, 7)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Input_onClick(
    e: JNIEnv,
    cb: JObject,
    d: JObject,
    button: jint,
) {
    invoke(e, "input rejected", |e| handle(e, &cb, &d, button));
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Input_onCancel(e: JNIEnv, cb: JObject, d: JObject) {
    invoke(e, "cancel failed", |e| handle(e, &cb, &d, -2));
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Input_onDismiss(e: JNIEnv, cb: JObject, d: JObject) {
    invoke(e, "dismiss failed", |e| handle(e, &cb, &d, 0));
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_BioAction_onClick(
    e: JNIEnv,
    cb: JObject,
    view: JObject,
) {
    invoke(e, "biometric action rejected", |e| {
        let Some(a) = owner(e, &cb)? else {
            return Ok(());
        };
        let tag = object(e, &view, "getTag", "Ljava/lang/Object;")?;
        ensure(!tag.is_null())?;
        let prompt_id = e.call_method(&tag, "longValue", "()J", &[])?.j()?;
        ensure(prompt_id > 0)?;
        biometry::begin(e, &a, "approve".into(), Some(prompt_id))
    });
}
pub(super) fn copy(e: &mut JNIEnv<'_>, a: &JObject<'_>, value: &str) -> JR<()> {
    let manager = service(e, a, "clipboard")?;
    let label = e.new_string("Harbor")?;
    let value = e.new_string(value)?;
    let clip = e
        .call_static_method(
            "android/content/ClipData",
            "newPlainText",
            "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Landroid/content/ClipData;",
            &[JValue::Object(&label), JValue::Object(&value)],
        )?
        .l()?;
    let bundle = e.new_object("android/os/PersistableBundle", "()V", &[])?;
    let key = e.new_string("android.content.extra.IS_SENSITIVE")?;
    e.call_method(
        &bundle,
        "putBoolean",
        "(Ljava/lang/String;Z)V",
        &[JValue::Object(&key), JValue::Bool(1)],
    )?;
    let desc = object(
        e,
        &clip,
        "getDescription",
        "Landroid/content/ClipDescription;",
    )?;
    e.call_method(
        desc,
        "setExtras",
        "(Landroid/os/PersistableBundle;)V",
        &[JValue::Object(&bundle)],
    )?;
    e.call_method(
        manager,
        "setPrimaryClip",
        "(Landroid/content/ClipData;)V",
        &[JValue::Object(&clip)],
    )?;
    render::simple(e, a, 13)
}
pub(super) fn pick(e: &mut JNIEnv<'_>, a: &JObject<'_>, name: Option<&str>, max: usize) -> JR<()> {
    let (code, action, mime) = if name.is_some() {
        (SAVE, "CREATE_DOCUMENT", "application/octet-stream")
    } else {
        (LOAD, "OPEN_DOCUMENT", "*/*")
    };
    let action = e.new_string(format!("android.intent.action.{action}"))?;
    let intent = e.new_object(
        "android/content/Intent",
        "(Ljava/lang/String;)V",
        &[JValue::Object(&action)],
    )?;
    for (method, value) in [
        ("addCategory", "android.intent.category.OPENABLE"),
        ("setType", mime),
    ] {
        let val = e.new_string(value)?;
        e.call_method(
            &intent,
            method,
            "(Ljava/lang/String;)Landroid/content/Intent;",
            &[JValue::Object(&val)],
        )?;
    }
    if let Some(title) = name {
        let key = e.new_string("android.intent.extra.TITLE")?;
        let val = e.new_string(title)?;
        e.call_method(
            &intent,
            "putExtra",
            "(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;",
            &[JValue::Object(&key), JValue::Object(&val)],
        )?;
    }
    assign(e, a, "fileLimit", max.try_into().map_err(|_| invalid())?)?;
    flag(e, a, "picking", true)?;
    e.call_method(
        a,
        "startActivityForResult",
        "(Landroid/content/Intent;I)V",
        &[JValue::Object(&intent), JValue::Int(code)],
    )?;
    Ok(())
}

fn resolver<'a>(e: &mut JNIEnv<'a>, a: &JObject<'_>) -> JR<JObject<'a>> {
    object(
        e,
        a,
        "getContentResolver",
        "Landroid/content/ContentResolver;",
    )
}
fn with_closed<T>(
    e: &mut JNIEnv<'_>,
    stream: &JObject<'_>,
    f: impl FnOnce(&mut JNIEnv<'_>) -> JR<T>,
) -> JR<T> {
    ensure(!stream.is_null())?;
    let r = f(e);
    if r.is_err() {
        clear(e);
    }
    void(e, stream, "close")?;
    r
}
fn write(e: &mut JNIEnv<'_>, a: &JObject<'_>, uri: &JObject<'_>, data: &[u8]) -> JR<()> {
    ensure(!data.is_empty())?;
    let resolver = resolver(e, a)?;
    let mode = e.new_string("wt")?;
    let stream = e
        .call_method(
            resolver,
            "openOutputStream",
            "(Landroid/net/Uri;Ljava/lang/String;)Ljava/io/OutputStream;",
            &[JValue::Object(uri), JValue::Object(&mode)],
        )?
        .l()?;
    with_closed(e, &stream, |e| {
        for chunk in data.chunks(32768) {
            let bytes = e.auto_local(e.byte_array_from_slice(chunk)?);
            let result = e.call_method(&stream, "write", "([B)V", &[JValue::Object(&bytes)]);
            if result.is_err() {
                clear(e);
            }
            wipe_bytes(e, &bytes)?;
            result?;
        }
        void(e, &stream, "flush")
    })
}
fn read(
    e: &mut JNIEnv<'_>,
    a: &JObject<'_>,
    uri: &JObject<'_>,
    max: usize,
) -> JR<Zeroizing<Vec<u8>>> {
    let resolver = resolver(e, a)?;
    let stream = e
        .call_method(
            resolver,
            "openInputStream",
            "(Landroid/net/Uri;)Ljava/io/InputStream;",
            &[JValue::Object(uri)],
        )?
        .l()?;
    with_closed(e, &stream, |e| {
        let bytes = e.new_byte_array(32768)?;
        let mut block = Zeroizing::new([0i8; 32768]);
        let mut data = Zeroizing::new(Vec::new());
        let result = (|| {
            loop {
                let n = e
                    .call_method(&stream, "read", "([B)I", &[JValue::Object(&bytes)])?
                    .i()?;
                if n == -1 {
                    break;
                }
                ensure((1..=32768).contains(&n) && data.len() + n as usize <= max)?;
                let chunk = &mut block[..n as usize];
                e.get_byte_array_region(&bytes, 0, chunk)?;
                data.extend(chunk.iter().map(|&b| b as u8));
            }
            Ok(data)
        })();
        if result.is_err() {
            clear(e);
        }
        wipe_bytes(e, &bytes)?;
        result
    })
}
fn open_coins(e: &mut JNIEnv<'_>, a: &JObject<'_>, uri: &JObject<'_>) -> JR<()> {
    let resolver = resolver(e, a)?;
    let mode = e.new_string("r")?;
    let pfd = e
        .call_method(
            resolver,
            "openFileDescriptor",
            "(Landroid/net/Uri;Ljava/lang/String;)Landroid/os/ParcelFileDescriptor;",
            &[JValue::Object(uri), JValue::Object(&mode)],
        )?
        .l()?;
    with_closed(e, &pfd, |e| {
        let fd = int(e, &pfd, "getFd")?;
        ensure(fd >= 0)?;
        let path = PathBuf::from(format!("/proc/self/fd/{fd}"));
        ensure(path.is_file())?;
        let f = std::fs::File::open(path).map_err(|_| invalid())?;
        ensure(render::import_coins(&private_root(e, a)?, f))
    })
}
fn transfer(
    e: &mut JNIEnv<'_>,
    a: &JObject<'_>,
    uri: &JObject<'_>,
    request: i32,
    max: usize,
) -> JR<()> {
    let generation = number(e, a, "epoch")?;
    let uri = e.new_global_ref(uri)?;
    render::wait(e, a, true)?;
    task::on(e, a, "render", move |e, a| {
        if !valid(e, a, generation)? {
            return Ok(());
        }
        let result = match request {
            LOAD => read(e, a, uri.as_obj(), max).map(|data| (8, data)),
            SAVE => write(e, a, uri.as_obj(), &render::take_output())
                .map(|()| (12, Zeroizing::default())),
            _ => open_coins(e, a, uri.as_obj()).map(|()| (9, Zeroizing::default())),
        };
        if result.is_err() {
            clear(e);
        }
        let (code, bytes) = result.unwrap_or_else(|_| (11, Zeroizing::default()));
        task::on(e, a, "main", move |e, a| {
            if valid(e, a, generation)? {
                render::wait(e, a, false)?;
                render::dispatch(e, a, code, 0., 0., bytes)?;
            }
            Ok(())
        })
    })
}
pub(super) fn coins(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<()> {
    let uri = get(e, a, "coinFile", URI)?;
    reset(e, a, "coinFile", URI)?;
    ensure(!uri.is_null())?;
    transfer(e, a, &uri, 0, 0)
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Main_document(
    e: JNIEnv,
    a: JObject,
    request: jint,
    result: jint,
    intent: JObject,
) {
    invoke(e, "document unavailable", |e| {
        if !yes(e, &a, "picking")? {
            return Ok(());
        }
        flag(e, &a, "picking", false)?;
        if !matches!(request, LOAD | SAVE) || result != -1 || intent.is_null() {
            return render::simple(e, &a, 7);
        }
        let uri = object(e, &intent, "getData", URI)?;
        if uri.is_null() {
            return render::simple(e, &a, 7);
        }
        let scheme = object(e, &uri, "getScheme", "Ljava/lang/String;")?;
        if scheme.is_null() || text(e, scheme)? != "content" {
            return render::simple(e, &a, 11);
        }
        let max = number(e, &a, "fileLimit")?;
        if request == LOAD && max == 0 {
            set(e, &a, "coinFile", URI, &uri)?;
            return render::simple(e, &a, 8);
        }
        transfer(e, &a, &uri, request, max.try_into().map_err(|_| invalid())?)
    });
}
