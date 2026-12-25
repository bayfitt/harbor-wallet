//! Android job and foreground service. Only a sync process opens sockets. Every network
//! operation is bound to the validated route and governed by the saved
//! policy. A route change stops the process, including Arti background work.
use super::*;
use wallet_policy::Conditions;
use wallet_state::settings::{Point, Settings, Traffic, link};

const PROFILE_OFFSET: i32 = if UNIFIED {
    match harbor_net::ACTIVE {
        harbor_net::Profile::Testnet4 => 0,
        harbor_net::Profile::Regtest => 1,
        harbor_net::Profile::Signet => 2,
        harbor_net::Profile::Mainnet => 3,
    }
} else {
    0
};
const JOB_ID: i32 = 48333 + PROFILE_OFFSET;
const JOB: &str = "Landroid/app/job/JobInfo$Builder;";
const NOTICE: &str = "Landroid/app/Notification$Builder;";
const NET: &str = "Landroid/net/Network;";
const NOT_STICKY: i32 = 2;
const POST_NOTIFICATIONS: &str = "android.permission.POST_NOTIFICATIONS";
const NOTIFICATION_PERMISSION_REQUEST: i32 = 741;
const NOTIFICATION_PREFERENCES: &str = "harbor.android.runtime-permissions";
const NOTIFICATION_DENIED_KEY: &str = "post_notifications_denied_v1";

struct PendingForegroundStart {
    job: String,
    data: Zeroizing<String>,
    permission_granted: Option<bool>,
}

static PENDING_FOREGROUND_START: LazyLock<Mutex<Option<PendingForegroundStart>>> =
    LazyLock::new(|| Mutex::new(None));

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NotificationDelivery {
    Visible,
    RequestPermission,
    Unavailable,
}

fn notification_delivery_from_state(
    api: i32,
    permission_granted: bool,
    previously_denied: bool,
    app_notifications_enabled: bool,
    channel_enabled: bool,
) -> NotificationDelivery {
    if api >= 33 && !permission_granted {
        return if previously_denied {
            NotificationDelivery::Unavailable
        } else {
            NotificationDelivery::RequestPermission
        };
    }
    if app_notifications_enabled && channel_enabled {
        NotificationDelivery::Visible
    } else {
        NotificationDelivery::Unavailable
    }
}

fn notification_permission_granted(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<bool> {
    if sdk(e)? < 33 {
        return Ok(true);
    }
    let name = e.new_string(POST_NOTIFICATIONS)?;
    Ok(e.call_method(
        a,
        "checkSelfPermission",
        "(Ljava/lang/String;)I",
        &[JValue::Object(&name)],
    )?
    .i()?
        == 0)
}

fn notification_preferences<'a>(e: &mut JNIEnv<'a>, a: &JObject<'_>) -> JR<JObject<'a>> {
    let name = e.new_string(NOTIFICATION_PREFERENCES)?;
    e.call_method(
        a,
        "getSharedPreferences",
        "(Ljava/lang/String;I)Landroid/content/SharedPreferences;",
        &[JValue::Object(&name), JValue::Int(0)],
    )?
    .l()
}

fn notification_was_denied(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<bool> {
    let prefs = notification_preferences(e, a)?;
    let key = e.new_string(NOTIFICATION_DENIED_KEY)?;
    e.call_method(
        &prefs,
        "getBoolean",
        "(Ljava/lang/String;Z)Z",
        &[JValue::Object(&key), JValue::Bool(0)],
    )?
    .z()
}

fn remember_notification_denial(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<()> {
    let prefs = notification_preferences(e, a)?;
    let editor = object(
        e,
        &prefs,
        "edit",
        "Landroid/content/SharedPreferences$Editor;",
    )?;
    let key = e.new_string(NOTIFICATION_DENIED_KEY)?;
    let editor = e
        .call_method(
            &editor,
            "putBoolean",
            "(Ljava/lang/String;Z)Landroid/content/SharedPreferences$Editor;",
            &[JValue::Object(&key), JValue::Bool(1)],
        )?
        .l()?;
    void(e, &editor, "apply")
}

fn app_notifications_enabled(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<bool> {
    let manager = service(e, a, "notification")?;
    e.call_method(&manager, "areNotificationsEnabled", "()Z", &[])?
        .z()
}

fn notification_channel_enabled(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<bool> {
    let manager = service(e, a, "notification")?;
    let key = e.new_string(format!("harbor.sync.{}", harbor_net::NAME))?;
    let channel = e
        .call_method(
            &manager,
            "getNotificationChannel",
            "(Ljava/lang/String;)Landroid/app/NotificationChannel;",
            &[JValue::Object(&key)],
        )?
        .l()?;
    if channel.is_null() {
        return Ok(true);
    }
    Ok(int(e, &channel, "getImportance")? != 0)
}

fn notification_delivery(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<NotificationDelivery> {
    let api = sdk(e)?;
    let granted = notification_permission_granted(e, a)?;
    let denied = api >= 33 && !granted && notification_was_denied(e, a)?;
    if api >= 33 && !granted && !denied {
        return Ok(NotificationDelivery::RequestPermission);
    }
    let app_enabled = app_notifications_enabled(e, a)?;
    let channel_enabled = notification_channel_enabled(e, a)?;
    Ok(notification_delivery_from_state(
        api,
        granted,
        denied,
        app_enabled,
        channel_enabled,
    ))
}

fn queue_foreground_start(job: &str, data: &str) -> JR<bool> {
    let mut pending = PENDING_FOREGROUND_START.lock().map_err(|_| invalid())?;
    if pending.is_some() {
        return Ok(false);
    }
    *pending = Some(PendingForegroundStart {
        job: job.to_owned(),
        data: Zeroizing::new(data.to_owned()),
        permission_granted: None,
    });
    Ok(true)
}

fn take_ready_foreground_start() -> JR<Option<PendingForegroundStart>> {
    let mut pending = PENDING_FOREGROUND_START.lock().map_err(|_| invalid())?;
    if pending
        .as_ref()
        .is_some_and(|start| start.permission_granted.is_some())
    {
        Ok(pending.take())
    } else {
        Ok(None)
    }
}

fn start_now(e: &mut JNIEnv<'_>, a: &JObject<'_>, job: &str, data: &str) -> JR<()> {
    let it = intent(e, a, "Sync", false)?;
    let key = e.new_string("job")?;
    let name = e.new_string(job)?;
    e.call_method(
        &it,
        "putExtra",
        "(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;",
        &[JValue::Object(&key), JValue::Object(&name)],
    )?;
    // Avoid creating immutable managed strings from a one-use tower ticket.
    let arg = e.new_string("data")?;
    let bytes = e.byte_array_from_slice(data.as_bytes())?;
    e.call_method(
        &it,
        "putExtra",
        "(Ljava/lang/String;[B)Landroid/content/Intent;",
        &[JValue::Object(&arg), JValue::Object(&bytes)],
    )?;
    let result = e.call_method(
        a,
        "startForegroundService",
        "(Landroid/content/Intent;)Landroid/content/ComponentName;",
        &[JValue::Object(&it)],
    );
    if result.is_err() {
        clear(e);
    }
    wipe_bytes(e, &bytes)?;
    ensure(!result?.l()?.is_null())
}

fn start_ready_foreground_start(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<()> {
    if !yes(e, a, "active")? {
        return Ok(());
    }
    let Some(start) = take_ready_foreground_start()? else {
        return Ok(());
    };
    if notification_delivery(e, a)? == NotificationDelivery::Unavailable {
        render::simple(e, a, 22)?;
    }
    start_now(e, a, &start.job, &start.data)
}

pub(super) fn resume_permission_start(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<()> {
    start_ready_foreground_start(e, a)
}

pub(super) fn cancel_permission_start() {
    if let Ok(mut pending) = PENDING_FOREGROUND_START.lock() {
        pending.take();
    }
}

pub(super) fn notification_permission_result(
    e: &mut JNIEnv<'_>,
    a: &JObject<'_>,
    code: i32,
) -> JR<bool> {
    if code != NOTIFICATION_PERMISSION_REQUEST {
        return Ok(false);
    }
    let granted = notification_permission_granted(e, a)?;
    let has_pending = {
        let mut pending = PENDING_FOREGROUND_START.lock().map_err(|_| invalid())?;
        if let Some(start) = pending.as_mut() {
            start.permission_granted = Some(granted);
            true
        } else {
            false
        }
    };
    if has_pending {
        if !granted {
            remember_notification_denial(e, a)?;
        }
        start_ready_foreground_start(e, a)?;
    }
    Ok(true)
}

fn component(class: &str) -> &str {
    if !UNIFIED {
        return class;
    }
    match class {
        "Main" => harbor_net::scoped!("", "Activity"),
        "Schedule" => harbor_net::scoped!("", "Schedule"),
        "Sync" => harbor_net::scoped!("", "Sync"),
        _ => unreachable!("unknown app component"),
    }
}

/// Called only by the UI process. Use an explicit non-exported component.
fn intent<'a>(e: &mut JNIEnv<'a>, a: &JObject<'_>, class: &str, stop: bool) -> JR<JObject<'a>> {
    let ty = e.find_class(format!("org/harbor/testnet/{}", component(class)))?;
    let it = e.new_object(
        "android/content/Intent",
        "(Landroid/content/Context;Ljava/lang/Class;)V",
        &[JValue::Object(a), JValue::Object(&ty)],
    )?;
    if stop {
        let action = e.new_string("stop")?;
        e.call_method(
            &it,
            "setAction",
            "(Ljava/lang/String;)Landroid/content/Intent;",
            &[JValue::Object(&action)],
        )?;
    }
    Ok(it)
}
pub(super) fn start(e: &mut JNIEnv<'_>, a: &JObject<'_>, job: &str, data: &str) -> JR<()> {
    match notification_delivery(e, a)? {
        NotificationDelivery::Visible => start_now(e, a, job, data),
        NotificationDelivery::Unavailable => {
            render::simple(e, a, 22)?;
            start_now(e, a, job, data)
        }
        NotificationDelivery::RequestPermission => {
            if !queue_foreground_start(job, data)? {
                return Ok(());
            }
            let name = e.new_string(POST_NOTIFICATIONS)?;
            let permissions = e.new_object_array(1, "java/lang/String", &name)?;
            if e.call_method(
                a,
                "requestPermissions",
                "([Ljava/lang/String;I)V",
                &[
                    JValue::Object(&permissions),
                    JValue::Int(NOTIFICATION_PERMISSION_REQUEST),
                ],
            )
            .is_err()
            {
                clear(e);
                cancel_permission_start();
                return Err(invalid());
            }
            Ok(())
        }
    }
}
pub(super) fn stop(e: &mut JNIEnv<'_>, a: &JObject<'_>) -> JR<()> {
    let it = intent(e, a, "Sync", true)?;
    e.call_method(
        a,
        "startService",
        "(Landroid/content/Intent;)Landroid/content/ComponentName;",
        &[JValue::Object(&it)],
    )?;
    Ok(())
}
pub(super) fn schedule(e: &mut JNIEnv<'_>, a: &JObject<'_>, enabled: bool, mobile: bool) -> JR<()> {
    let scheduler = service(e, a, "jobscheduler")?;
    if !enabled {
        return integer(e, &scheduler, "cancel", JOB_ID);
    }
    let class = e.find_class(format!("org/harbor/testnet/{}", component("Schedule")))?;
    let component = e.new_object(
        "android/content/ComponentName",
        "(Landroid/content/Context;Ljava/lang/Class;)V",
        &[JValue::Object(a), JValue::Object(&class)],
    )?;
    let b = e.new_object(
        "android/app/job/JobInfo$Builder",
        "(ILandroid/content/ComponentName;)V",
        &[JValue::Int(JOB_ID), JValue::Object(&component)],
    )?;
    e.call_method(
        &b,
        "setRequiredNetworkType",
        format!("(I){JOB}"),
        &[JValue::Int(if mobile { 1 } else { 2 })],
    )?;
    for option in [
        "setRequiresCharging",
        "setRequiresStorageNotLow",
        "setRequiresBatteryNotLow",
        "setPersisted",
    ] {
        e.call_method(&b, option, format!("(Z){JOB}"), &[JValue::Bool(1)])?;
    }
    e.call_method(
        &b,
        "setPeriodic",
        format!("(JJ){JOB}"),
        &[JValue::Long(3600000), JValue::Long(900000)],
    )?;
    let info = object(e, &b, "build", "Landroid/app/job/JobInfo;")?;
    ensure(
        e.call_method(
            scheduler,
            "schedule",
            "(Landroid/app/job/JobInfo;)I",
            &[JValue::Object(&info)],
        )?
        .i()?
            == 1,
    )
}
fn notice(e: &mut JNIEnv<'_>, c: &JObject<'_>) -> JR<()> {
    let manager = service(e, c, "notification")?;
    let key = e.new_string(format!("harbor.sync.{}", harbor_net::NAME))?;
    let name = e.new_string(format!("{} network tasks", harbor_net::LABEL))?;
    let channel = e.new_object(
        "android/app/NotificationChannel",
        "(Ljava/lang/String;Ljava/lang/CharSequence;I)V",
        &[JValue::Object(&key), JValue::Object(&name), JValue::Int(2)],
    )?;
    e.call_method(
        manager,
        "createNotificationChannel",
        "(Landroid/app/NotificationChannel;)V",
        &[JValue::Object(&channel)],
    )?;
    let b = e.new_object(
        "android/app/Notification$Builder",
        "(Landroid/content/Context;Ljava/lang/String;)V",
        &[JValue::Object(c), JValue::Object(&key)],
    )?;
    let icon = e
        .get_static_field("android/R$drawable", "stat_sys_download", "I")?
        .i()?;
    e.call_method(
        &b,
        "setSmallIcon",
        format!("(I){NOTICE}"),
        &[JValue::Int(icon)],
    )?;
    for (method, msg) in [
        ("setContentTitle", format!("Harbor · {}", harbor_net::BADGE)),
        ("setContentText", "Private network task in progress".into()),
    ] {
        let word = e.new_string(msg)?;
        e.call_method(
            &b,
            method,
            format!("(Ljava/lang/CharSequence;){NOTICE}"),
            &[JValue::Object(&word)],
        )?;
    }
    for (id, kind, method) in [(0, "Main", "getActivity"), (1, "Sync", "getService")] {
        let it = intent(e, c, kind, id == 1)?;
        let pending = e
            .call_static_method(
                "android/app/PendingIntent",
                method,
                "(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;",
                &[
                    JValue::Object(c),
                    JValue::Int(id),
                    JValue::Object(&it),
                    JValue::Int(0x0400_0000),
                ],
            )?
            .l()?;
        if id == 0 {
            e.call_method(
                &b,
                "setContentIntent",
                format!("(Landroid/app/PendingIntent;){NOTICE}"),
                &[JValue::Object(&pending)],
            )?;
        } else {
            let label = e.new_string("Stop")?;
            e.call_method(
                &b,
                "addAction",
                format!("(ILjava/lang/CharSequence;Landroid/app/PendingIntent;){NOTICE}"),
                &[
                    JValue::Int(0),
                    JValue::Object(&label),
                    JValue::Object(&pending),
                ],
            )?;
        }
    }
    e.call_method(&b, "setOngoing", format!("(Z){NOTICE}"), &[JValue::Bool(1)])?;
    let notification = object(e, &b, "build", "Landroid/app/Notification;")?;
    e.call_method(
        c,
        "startForeground",
        "(ILandroid/app/Notification;)V",
        &[
            JValue::Int(4 + PROFILE_OFFSET),
            JValue::Object(&notification),
        ],
    )?;
    Ok(())
}
fn in_service(e: &mut JNIEnv<'_>) -> JR<bool> {
    let process = e
        .call_static_method(
            "android/app/Application",
            "getProcessName",
            "()Ljava/lang/String;",
            &[],
        )?
        .l()?;
    let expected = if UNIFIED {
        format!("{APP_ID}:{}_sync", harbor_net::NAME)
    } else {
        format!("{APP_ID}:sync")
    };
    Ok(text(e, process)? == expected)
}
fn attribute(e: &mut JNIEnv<'_>, caps: &JObject<'_>, name: &str, n: i32) -> JR<bool> {
    e.call_method(caps, name, "(I)Z", &[JValue::Int(n)])?.z()
}
fn route(e: &mut JNIEnv<'_>, caps: &JObject<'_>) -> JR<u8> {
    if caps.is_null()
        || !attribute(e, caps, "hasCapability", 12)?
        || !attribute(e, caps, "hasCapability", 16)?
    {
        return Ok(0);
    }
    // Android can report a VPN and its underlying transport together.
    // Unknown or simultaneous underlays never inherit Wi-Fi consent.
    let vpn = attribute(e, caps, "hasTransport", 4)?;
    if vpn == attribute(e, caps, "hasCapability", 15)? {
        return Ok(4);
    }
    let wifi = attribute(e, caps, "hasTransport", 1)?;
    let mobile = attribute(e, caps, "hasTransport", 0)?;
    Ok(underlay(
        vpn,
        wifi,
        mobile,
        attribute(e, caps, "hasCapability", 11)?,
    ))
}
fn underlay(vpn: bool, wifi: bool, mobile: bool, unmetered: bool) -> u8 {
    let base = match (wifi, mobile, unmetered) {
        (true, false, true) => 1,
        (true, false, false) => 2,
        (false, true, _) => 3,
        _ => return 4,
    };
    base + if vpn { 4 } else { 0 }
}
fn clock(e: &mut JNIEnv<'_>) -> JR<(u32, u8)> {
    let calendar = e
        .call_static_method(
            "java/util/Calendar",
            "getInstance",
            "()Ljava/util/Calendar;",
            &[],
        )?
        .l()?;
    let mut get = |field: i32| {
        e.call_method(&calendar, "get", "(I)I", &[JValue::Int(field)])?
            .i()
    };
    Ok((
        (get(1)? * 10000 + (get(2)? + 1) * 100 + get(5)?) as u32,
        get(11)? as u8,
    ))
}
fn conditions(
    e: &mut JNIEnv<'_>,
    c: &JObject<'_>,
    manager: &JObject<'_>,
    network: &JObject<'_>,
) -> JR<(u8, Conditions)> {
    let capabilities = e
        .call_method(
            manager,
            "getNetworkCapabilities",
            "(Landroid/net/Network;)Landroid/net/NetworkCapabilities;",
            &[JValue::Object(network)],
        )?
        .l()?;
    let code = route(e, &capabilities)?;
    let battery = service(e, c, "batterymanager")?;
    let power = service(e, c, "power")?;
    let files = object(e, c, "getNoBackupFilesDir", "Ljava/io/File;")?;
    let remaining = e.call_method(files, "getUsableSpace", "()J", &[])?.j()?;
    let state = Conditions {
        link: link(code),
        charging: e.call_method(battery, "isCharging", "()Z", &[])?.z()?,
        hot: sdk(e)? >= 29 && int(e, &power, "getCurrentThermalStatus")? >= 3,
        storage_low: remaining < 160 * 1024 * 1024,
        hour_local: clock(e)?.1,
    };
    Ok((code, state))
}
fn pause(root: &Path, why: i32) {
    engine::cancel();
    let reason = match why {
        1 => "Paused. Use unmetered Wi-Fi or review network settings.",
        2 => "Paused to protect battery, temperature or storage.",
        3 => "Stopped. Network tasks are paused.",
        _ => "Network unavailable. Sync paused.",
    };
    let _ = engine::Status::load(root).and_then(|mut s| s.update(root, reason, false, true));
}
struct Work {
    service: GlobalRef,
    job: Option<GlobalRef>,
    network: GlobalRef,
    manager: GlobalRef,
    main: GlobalRef,
    changes: GlobalRef,
    root: PathBuf,
    route: u8,
    _traffic_lock: Option<std::fs::File>,
}
thread_local! {static LIVE:RefCell<Option<Work>>=const{RefCell::new(None)};}
fn running() -> bool {
    LIVE.with_borrow(Option::is_some)
}
fn foreground() -> bool {
    LIVE.with_borrow(|w| w.as_ref().is_some_and(|w| w.job.is_none()))
}
impl Work {
    fn usage(&self, e: &mut JNIEnv<'_>, begin: bool) -> JR<()> {
        let uid = e
            .call_static_method("android/os/Process", "myUid", "()I", &[])?
            .i()?;
        let mut bytes = |method: &str| {
            e.call_static_method(
                "android/net/TrafficStats",
                method,
                "(I)J",
                &[JValue::Int(uid)],
            )?
            .j()
        };
        let (rx, tx) = (bytes("getUidRxBytes")?, bytes("getUidTxBytes")?);
        let resolver = object(
            e,
            self.service.as_obj(),
            "getContentResolver",
            "Landroid/content/ContentResolver;",
        )?;
        let boot = e.new_string("boot_count")?;
        let count = e
            .call_static_method(
                "android/provider/Settings$Global",
                "getInt",
                "(Landroid/content/ContentResolver;Ljava/lang/String;I)I",
                &[
                    JValue::Object(&resolver),
                    JValue::Object(&boot),
                    JValue::Int(-1),
                ],
            )?
            .i()?;
        let point = Point {
            rx,
            tx,
            boot: i64::from(count),
            date: clock(e)?.0,
            link: self.route,
        };
        if UNIFIED && begin {
            Traffic::begin_profile_session(&self.root, point)
        } else {
            Traffic::update(&self.root, point, begin, None)
        }
        .map_err(|_| invalid())
    }
    fn arm(&self, e: &mut JNIEnv<'_>) -> JR<()> {
        ensure(
            e.call_method(
                &self.main,
                "postDelayed",
                "(Ljava/lang/Runnable;J)Z",
                &[JValue::Object(&self.changes), JValue::Long(3000)],
            )?
            .z()?,
        )
    }
    fn heartbeat(&self, e: &mut JNIEnv<'_>) -> JR<()> {
        let (code, state) = conditions(e, &self.service, &self.manager, &self.network)?;
        ensure(
            code == self.route
                && Settings::load(&self.root)
                    .is_ok_and(|s| s.may_run(state, self.job.is_none(), engine::time())),
        )?;
        self.usage(e, false)?;
        self.arm(e)
    }
}

fn begin(
    e: &mut JNIEnv<'_>,
    c: &JObject<'_>,
    job: Option<&JObject<'_>>,
    command: String,
    data: Zeroizing<Vec<u8>>,
) -> JR<bool> {
    ensure(in_service(e)?)?;
    if running() {
        return Ok(false);
    }
    let root = private_root(e, c)?;
    // Android reports traffic for the app UID. Keep a single worker active
    // across profiles so measured bytes can be attributed to its profile.
    let traffic_lock = if UNIFIED {
        let path = root.parent().ok_or_else(invalid)?.join("sync.lock");
        match wallet_state::files::exclusive(&path) {
            Ok(lock) => Some(lock),
            Err(wallet_state::Error::Busy) => {
                if job.is_none() {
                    let _ = engine::Status::load(&root).and_then(|mut s| {
                        s.update(&root, "Another Harbor network is syncing.", false, true)
                    });
                }
                return Ok(false);
            }
            Err(_) => return Err(invalid()),
        }
    } else {
        None
    };
    let manager = service(e, c, "connectivity")?;
    let pinned = object(e, &manager, "getActiveNetwork", NET)?;
    if pinned.is_null() {
        pause(&root, 1);
        return Ok(false);
    }
    let manual = job.is_none();
    let (code, state) = conditions(e, c, &manager, &pinned)?;
    let settings = Settings::load(&root).map_err(|_| invalid())?;
    if code == 0
        || !settings.may_run(state, manual, engine::time())
        || !e
            .call_method(
                &manager,
                "bindProcessToNetwork",
                "(Landroid/net/Network;)Z",
                &[JValue::Object(&pinned)],
            )?
            .z()?
    {
        if manual {
            pause(&root, if state.hot || state.storage_low { 2 } else { 1 });
        }
        return Ok(false);
    }
    let callback = e.new_object("org/harbor/testnet/Network", "()V", &[])?;
    let looper = e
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
        &[JValue::Object(&looper)],
    )?;
    let work = Work {
        service: e.new_global_ref(c)?,
        job: job.map(|v| e.new_global_ref(v)).transpose()?,
        network: e.new_global_ref(&pinned)?,
        manager: e.new_global_ref(&manager)?,
        main: e.new_global_ref(&handler)?,
        changes: e.new_global_ref(&callback)?,
        root: root.clone(),
        route: code,
        _traffic_lock: traffic_lock,
    };
    e.call_method(
        &manager,
        "registerDefaultNetworkCallback",
        "(Landroid/net/ConnectivityManager$NetworkCallback;Landroid/os/Handler;)V",
        &[JValue::Object(&callback), JValue::Object(&handler)],
    )?;
    let main = work.main.clone();
    LIVE.set(Some(work));
    let started = (|| {
        LIVE.with_borrow(|w| -> JR<()> {
            let w = w.as_ref().ok_or_else(invalid)?;
            w.usage(e, true)?;
            w.arm(e)
        })?;
        let handler = task::thread(e, "HarborNetwork")?;
        task::post(e, &handler, move |e| {
            let result = catch_unwind(AssertUnwindSafe(|| {
                let argument = std::str::from_utf8(&data).map_err(|_| engine::Error::Config)?;
                engine::run(&root, &command, argument, state, manual)
            }));
            let why = if result.is_err() { 2 } else { 0 };
            task::post(e, &main, move |e| finish(e, why, true))
        })
    })();
    if started.is_err() {
        clear(e);
        finish(e, 2, false)?;
        return Ok(false);
    }
    Ok(true)
}
fn finish(e: &mut JNIEnv<'_>, why: i32, notify: bool) -> JR<()> {
    let Some(work) = LIVE.take() else {
        return Ok(());
    };
    if why != 0 {
        pause(&work.root, why)
    }
    if work.usage(e, false).is_err() {
        clear(e)
    }
    if e.call_method(
        &work.manager,
        "unregisterNetworkCallback",
        "(Landroid/net/ConnectivityManager$NetworkCallback;)V",
        &[JValue::Object(&work.changes)],
    )
    .is_err()
    {
        clear(e)
    }
    if let Some(job) = &work.job {
        if notify
            && e.call_method(
                &work.service,
                "jobFinished",
                "(Landroid/app/job/JobParameters;Z)V",
                &[JValue::Object(job), JValue::Bool(0)],
            )
            .is_err()
        {
            clear(e);
        }
    } else if close_service(e, &work.service).is_err() {
        clear(e);
    }
    // Arti runs several asynchronous maintenance tasks. Ending only this
    // dedicated process guarantees they cannot use a subsequent route.
    ensure(in_service(e)?)?;
    let pid = e
        .call_static_method("android/os/Process", "myPid", "()I", &[])?
        .i()?;
    e.call_static_method(
        "android/os/Process",
        "killProcess",
        "(I)V",
        &[JValue::Int(pid)],
    )?;
    Ok(())
}
fn close_service(e: &mut JNIEnv<'_>, c: &JObject<'_>) -> JR<()> {
    integer(e, c, "stopForeground", 1)?;
    void(e, c, "stopSelf")
}
fn command(e: &mut JNIEnv<'_>, c: &JObject<'_>, it: &JObject<'_>) -> JR<()> {
    let stop = if it.is_null() {
        true
    } else {
        let name = object(e, it, "getAction", "Ljava/lang/String;")?;
        !name.is_null() && text(e, name)? == "stop"
    };
    if stop {
        finish(e, 3, true)?;
        return void(e, c, "stopSelf");
    }
    notice(e, c)?;
    if foreground() {
        return Ok(());
    }
    let key = e.new_string("job")?;
    let name = e
        .call_method(
            it,
            "getStringExtra",
            "(Ljava/lang/String;)Ljava/lang/String;",
            &[JValue::Object(&key)],
        )?
        .l()?;
    let job = text(e, name)?;
    let arg = e.new_string("data")?;
    let bytes = JByteArray::from(
        e.call_method(
            it,
            "getByteArrayExtra",
            "(Ljava/lang/String;)[B",
            &[JValue::Object(&arg)],
        )?
        .l()?,
    );
    let data = Zeroizing::new(e.convert_byte_array(&bytes)?);
    wipe_bytes(e, &bytes)?;
    if !begin(e, c, None, job, data)? {
        close_service(e, c)?
    }
    Ok(())
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Sync_onStartCommand(
    e: JNIEnv,
    c: JObject,
    it: JObject,
    _flags: jint,
    _id: jint,
) -> jint {
    invoke(e, "foreground worker unavailable", |e| {
        if command(e, &c, &it).is_err() {
            clear(e);
            if let Ok(root) = private_root(e, &c) {
                pause(&root, 0)
            }
            close_service(e, &c)?;
            return Err(invalid());
        }
        Ok(())
    });
    NOT_STICKY
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Sync_onBind(
    _: JNIEnv,
    _: JObject,
    _: JObject,
) -> jobject {
    std::ptr::null_mut()
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Sync_destroyed(e: JNIEnv, _: JObject) {
    invoke(e, "foreground worker ended", |e| {
        if foreground() {
            finish(e, 3, true)
        } else {
            Ok(())
        }
    });
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Sync_onTimeout(
    e: JNIEnv,
    c: JObject,
    _id: jint,
    _kind: jint,
) {
    invoke(e, "network time limit", |e| {
        if foreground() {
            finish(e, 2, true)?;
        }
        void(e, &c, "stopSelf")
    });
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Schedule_onStartJob(
    e: JNIEnv,
    c: JObject,
    job: JObject,
) -> jboolean {
    invoke(e, "scheduled task unavailable", |e| {
        Ok(begin(e, &c, Some(&job), "sync".into(), Zeroizing::default())?.into())
    })
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Schedule_onStopJob(
    e: JNIEnv,
    _: JObject,
    _: JObject,
) -> jboolean {
    invoke(e, "scheduled task ended", |e| {
        if !foreground() {
            finish(e, 2, false)?
        }
        Ok(0)
    })
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Network_run(e: JNIEnv, _: JObject) {
    invoke(e, "network check failed", |e| {
        if LIVE.with_borrow(|w| w.as_ref().is_some_and(|w| w.heartbeat(e).is_err())) {
            clear(e);
            finish(e, 2, true)?;
        }
        Ok(())
    })
}
fn check_route(
    e: &mut JNIEnv<'_>,
    network: &JObject<'_>,
    changed: impl FnOnce(bool, u8) -> bool,
) -> JR<()> {
    let stop = LIVE.with_borrow(|w| -> JR<bool> {
        let Some(w) = w else { return Ok(false) };
        let same = e
            .call_method(
                network,
                "equals",
                "(Ljava/lang/Object;)Z",
                &[JValue::Object(&w.network)],
            )?
            .z()?;
        Ok(changed(same, w.route))
    });
    if stop.unwrap_or(true) {
        clear(e);
        finish(e, 1, true)?;
    }
    Ok(())
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Network_onLost(e: JNIEnv, _: JObject, n: JObject) {
    invoke(e, "network lost", |e| check_route(e, &n, |same, _| same));
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Network_onAvailable(
    e: JNIEnv,
    _: JObject,
    n: JObject,
) {
    invoke(e, "network changed", |e| {
        check_route(e, &n, |same, _| !same)
    });
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Network_onBlockedStatusChanged(
    e: JNIEnv,
    _: JObject,
    n: JObject,
    blocked: jboolean,
) {
    if blocked != 0 {
        invoke(e, "network blocked", |e| check_route(e, &n, |same, _| same));
    }
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_harbor_testnet_Network_onCapabilitiesChanged(
    e: JNIEnv,
    _: JObject,
    n: JObject,
    caps: JObject,
) {
    invoke(e, "route changed", |e| {
        let code = route(e, &caps).unwrap_or_default();
        clear(e);
        check_route(e, &n, |same, before| same && code != before)
    });
}

#[cfg(test)]
mod notification_permission_tests {
    use super::*;

    #[test]
    fn requests_runtime_permission_only_on_android_13_before_a_denial() {
        assert_eq!(
            notification_delivery_from_state(32, false, false, true, true),
            NotificationDelivery::Visible
        );
        assert_eq!(
            notification_delivery_from_state(33, false, false, false, true),
            NotificationDelivery::RequestPermission
        );
        assert_eq!(
            notification_delivery_from_state(36, false, true, false, true),
            NotificationDelivery::Unavailable
        );
        assert_eq!(
            notification_delivery_from_state(36, true, false, true, true),
            NotificationDelivery::Visible
        );
    }

    #[test]
    fn disabled_notifications_or_channel_keep_the_foreground_worker_on_fallback() {
        assert_eq!(
            notification_delivery_from_state(36, true, false, false, true),
            NotificationDelivery::Unavailable
        );
        assert_eq!(
            notification_delivery_from_state(36, true, false, true, false),
            NotificationDelivery::Unavailable
        );
    }
}
