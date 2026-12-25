//! One-shot messages between Android Loopers. Only an opaque monotonic ID
//! crosses via the component stub. Rust owns and drops the payload.
use super::*;

type Work = Box<dyn for<'a> FnOnce(&mut JNIEnv<'a>) -> JR<()> + Send>;
static QUEUE: LazyLock<Mutex<BTreeMap<i64, Work>>> = LazyLock::new(|| Mutex::new(BTreeMap::new()));
static NEXT: AtomicI64 = AtomicI64::new(1);
static RENDER: OnceLock<GlobalRef> = OnceLock::new();

pub(super) fn thread(e: &mut JNIEnv<'_>, name: &str) -> JR<GlobalRef> {
    let name = e.new_string(name)?;
    let thread = e.new_object(
        "android/os/HandlerThread",
        "(Ljava/lang/String;)V",
        &[JValue::Object(&name)],
    )?;
    void(e, &thread, "start")?;
    let looper = object(e, &thread, "getLooper", "Landroid/os/Looper;")?;
    let handler = e.new_object(
        "android/os/Handler",
        "(Landroid/os/Looper;)V",
        &[JValue::Object(&looper)],
    )?;
    e.new_global_ref(handler)
}
pub(super) fn handlers(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<()> {
    if RENDER.get().is_none() {
        let _ = RENDER.set(thread(e, "HarborView")?);
    }
    set(
        e,
        a,
        "render",
        HANDLER,
        RENDER.get().ok_or_else(invalid)?.as_obj(),
    )?;
    let main = e
        .call_static_method(
            "android/os/Looper",
            "getMainLooper",
            "()Landroid/os/Looper;",
            &[],
        )?
        .l()?;
    let handler = e.new_object(
        "android/os/Handler",
        "(Landroid/os/Looper;)V",
        &[JValue::Object(&main)],
    )?;
    set(e, a, "main", HANDLER, &handler)
}
pub(super) fn post(
    e: &mut JNIEnv<'_>,
    handler: &JObject<'_>,
    f: impl for<'a> FnOnce(&mut JNIEnv<'a>) -> JR<()> + Send + 'static,
) -> JR<()> {
    let task = e.new_object("org/harbor/testnet/Task", "()V", &[])?;
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    e.set_field(&task, "cookie", "J", JValue::Long(id))?;
    {
        let mut q = QUEUE.lock().map_err(|_| invalid())?;
        ensure(q.len() < 1024)?;
        q.insert(id, Box::new(f));
    }
    let result = e
        .call_method(
            handler,
            "post",
            "(Ljava/lang/Runnable;)Z",
            &[JValue::Object(&task)],
        )
        .and_then(|r| r.z());
    if !matches!(result, Ok(true)) {
        QUEUE.lock().map_err(|_| invalid())?.remove(&id);
        return Err(invalid());
    }
    Ok(())
}
pub(super) fn on(
    e: &mut JNIEnv<'_>,
    a: &JObject<'_>,
    name: &str,
    f: impl for<'a> FnOnce(&mut JNIEnv<'a>, &JObject<'_>) -> JR<()> + Send + 'static,
) -> JR<()> {
    let handler = get(e, a, name, HANDLER)?;
    let activity = e.new_global_ref(a)?;
    post(e, &handler, move |e| f(e, activity.as_obj()))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Task_run(e: JNIEnv, task: JObject) {
    invoke(e, "queued task failed", |e| {
        let id = e.get_field(task, "cookie", "J")?.j()?;
        let work = QUEUE.lock().map_err(|_| invalid())?.remove(&id);
        if let Some(work) = work {
            work(e)?;
        }
        Ok(())
    });
}
