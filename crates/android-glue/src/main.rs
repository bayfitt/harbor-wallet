//! Android requires managed entry points for Activity and Service. Generate
//! descriptors only. Keep lifecycle, rendering and authentication in Rust.
#![forbid(unsafe_code)]
mod class;
use class::Class;
use std::{env, fs, path::Path};

fn classes(unified: bool) -> Vec<Class> {
    const ACTIVITY: &str = "Lorg/harbor/testnet/Main;";
    const HANDLER: &str = "Landroid/os/Handler;";
    let listener = |name: &str, base: &str| {
        Class::new(name, base)
            .field("activity", ACTIVITY)
            .field("epoch", "I")
    };
    let component = |name, base| {
        let class = Class::new(name, base);
        if unified {
            class.load_profile_library()
        } else {
            class.load_library()
        }
    };
    vec![
        component("Main", "android/app/Activity")
            .fields(&[
                ("render", HANDLER),
                ("main", HANDLER),
                ("surface", "Lorg/harbor/testnet/Surface;"),
                ("dialog", "Landroid/app/AlertDialog;"),
                ("editor", "Landroid/widget/EditText;"),
                ("coinFile", "Landroid/net/Uri;"),
                ("screenOff", "Lorg/harbor/testnet/ScreenOff;"),
                ("idle", "Ljava/lang/Runnable;"),
                ("poll", "Ljava/lang/Runnable;"),
                ("root", "Ljava/lang/String;"),
                ("fileLimit", "I"),
                ("epoch", "I"),
                ("picking", "Z"),
                ("active", "Z"),
                ("pendingPaint", "Z"),
                ("paintAgain", "Z"),
                ("waiting", "Z"),
                ("reveal", "Z"),
                ("closed", "Z"),
                ("auth", "Lorg/harbor/testnet/Auth;"),
                ("camera", "Lorg/harbor/testnet/Lens;"),
                ("permission", "Z"),
                ("frameTimer", "Ljava/lang/Runnable;"),
            ])
            .lifecycle("onCreate", "(Landroid/os/Bundle;)V", "created", true)
            .lifecycle("onResume", "()V", "resumed", true)
            .lifecycle("onPause", "()V", "paused", false)
            .lifecycle("onDestroy", "()V", "destroyed", false)
            .lifecycle("onUserInteraction", "()V", "interaction", true)
            .lifecycle(
                "onActivityResult",
                "(IILandroid/content/Intent;)V",
                "document",
                true,
            )
            .lifecycle(
                "onRequestPermissionsResult",
                "(I[Ljava/lang/String;[I)V",
                "permissionResult",
                true,
            )
            .native("onBackPressed", "()V"),
        Class::new("Surface", "android/view/View")
            .fields(&[
                ("activity", ACTIVITY),
                ("bitmap", "Landroid/graphics/Bitmap;"),
                ("data", "[I"),
            ])
            .native("onDraw", "(Landroid/graphics/Canvas;)V")
            .native("onSizeChanged", "(IIII)V")
            .native("onTouchEvent", "(Landroid/view/MotionEvent;)Z"),
        Class::new("Task", "java/lang/Object")
            .implements("java/lang/Runnable")
            .field("cookie", "J")
            .native("run", "()V"),
        listener("Timer", "java/lang/Object")
            .implements("java/lang/Runnable")
            .field("kind", "I")
            .native("run", "()V"),
        listener("ScreenOff", "android/content/BroadcastReceiver").native(
            "onReceive",
            "(Landroid/content/Context;Landroid/content/Intent;)V",
        ),
        listener("Back", "java/lang/Object")
            .implements("android/window/OnBackInvokedCallback")
            .native("onBackInvoked", "()V"),
        Class::new("Insets", "java/lang/Object")
            .implements("android/view/View$OnApplyWindowInsetsListener")
            .native(
                "onApplyWindowInsets",
                "(Landroid/view/View;Landroid/view/WindowInsets;)Landroid/view/WindowInsets;",
            ),
        listener("Input", "java/lang/Object")
            .implements("android/content/DialogInterface$OnClickListener")
            .implements("android/content/DialogInterface$OnCancelListener")
            .implements("android/content/DialogInterface$OnDismissListener")
            .native("onClick", "(Landroid/content/DialogInterface;I)V")
            .native("onCancel", "(Landroid/content/DialogInterface;)V")
            .native("onDismiss", "(Landroid/content/DialogInterface;)V"),
        listener("BioAction", "java/lang/Object")
            .implements("android/view/View$OnClickListener")
            .native("onClick", "(Landroid/view/View;)V"),
        listener(
            "Auth",
            "android/hardware/biometrics/BiometricPrompt$AuthenticationCallback",
        )
        .implements("android/content/DialogInterface$OnClickListener")
        .fields(&[
            ("signal", "Landroid/os/CancellationSignal;"),
            ("grant", "[B"),
            ("enroll", "Z"),
            ("wallet", "Z"),
            ("approve", "Z"),
            ("cipher", "Ljavax/crypto/Cipher;"),
            ("approved", "Z"),
        ])
        .native("onClick", "(Landroid/content/DialogInterface;I)V")
        .native(
            "onAuthenticationSucceeded",
            "(Landroid/hardware/biometrics/BiometricPrompt$AuthenticationResult;)V",
        )
        .native("onAuthenticationError", "(ILjava/lang/CharSequence;)V"),
        listener(
            "Lens",
            "android/hardware/camera2/CameraDevice$StateCallback",
        )
        .implements("android/media/ImageReader$OnImageAvailableListener")
        .fields(&[
            ("device", "Landroid/hardware/camera2/CameraDevice;"),
            ("reader", "Landroid/media/ImageReader;"),
            ("preview", "Landroid/widget/ImageView;"),
            ("bitmap", "Landroid/graphics/Bitmap;"),
            ("deviceAngle", "I"),
            ("lastFrame", "J"),
            ("busy", "Z"),
            ("text", "Landroid/widget/TextView;"),
        ])
        .native("onOpened", "(Landroid/hardware/camera2/CameraDevice;)V")
        .native(
            "onDisconnected",
            "(Landroid/hardware/camera2/CameraDevice;)V",
        )
        .native("onError", "(Landroid/hardware/camera2/CameraDevice;I)V")
        .native("onImageAvailable", "(Landroid/media/ImageReader;)V"),
        Class::new(
            "Capture",
            "android/hardware/camera2/CameraCaptureSession$StateCallback",
        )
        .field("lens", "Lorg/harbor/testnet/Lens;")
        .native(
            "onConfigured",
            "(Landroid/hardware/camera2/CameraCaptureSession;)V",
        )
        .native(
            "onConfigureFailed",
            "(Landroid/hardware/camera2/CameraCaptureSession;)V",
        ),
        component("Schedule", "android/app/job/JobService")
            .native("onStartJob", "(Landroid/app/job/JobParameters;)Z")
            .native("onStopJob", "(Landroid/app/job/JobParameters;)Z"),
        component("Sync", "android/app/Service")
            .native("onStartCommand", "(Landroid/content/Intent;II)I")
            .native("onBind", "(Landroid/content/Intent;)Landroid/os/IBinder;")
            .lifecycle("onDestroy", "()V", "destroyed", false)
            .native("onTimeout", "(II)V"),
        Class::new("Network", "android/net/ConnectivityManager$NetworkCallback")
            .implements("java/lang/Runnable")
            .native("run", "()V")
            .native("onBlockedStatusChanged", "(Landroid/net/Network;Z)V")
            .native("onAvailable", "(Landroid/net/Network;)V")
            .native(
                "onCapabilitiesChanged",
                "(Landroid/net/Network;Landroid/net/NetworkCapabilities;)V",
            )
            .native("onLost", "(Landroid/net/Network;)V"),
    ]
}
fn manifest(unified: bool) -> String {
    let source = include_str!("../../../android/AndroidManifest.xml");
    if unified {
        let (header, _) = source
            .split_once("        <activity ")
            .expect("legacy component declarations");
        return header
            .replace("org.harbor.testnet", harbor_net::ANDROID_UNIFIED_ID)
            .replace("Harbor Testnet4", "Harbor")
            .replace("android:versionCode=\"1\"", "android:versionCode=\"3\"")
            .replace("0.1.0-testnet4", "1.0.0")
            .replace(
                "android:extractNativeLibs=\"false\"",
                "android:extractNativeLibs=\"true\"",
            )
            + include_str!("../../../android/unified/components.xml")
            + "    </application>\n</manifest>\n";
    }
    source
        .replace(
            "package=\"org.harbor.testnet\"",
            &format!("package=\"{}\"", harbor_net::APPLICATION_ID),
        )
        .replace("android:name=\".", "android:name=\"org.harbor.testnet.")
        .replace("Harbor Testnet4", &format!("Harbor {}", harbor_net::LABEL))
        .replace("0.1.0-testnet4", &format!("1.0.0-{}", harbor_net::NAME))
}
fn main() -> std::io::Result<()> {
    let mut args = env::args_os().skip(1);
    let out = args.next().expect("pass the empty Android build directory");
    let unified = match args.next().as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("--unified") => true,
        None => false,
        _ => panic!("expected --unified or no mode argument"),
    };
    let dir = Path::new(&out);
    fs::create_dir_all(dir)?;
    let mut symbols = Vec::new();
    for c in classes(unified) {
        c.write(&dir.join("classes"))?;
        symbols.extend(c.symbols);
    }
    symbols.sort();
    fs::write(dir.join("symbols"), symbols.join("\n") + "\n")?;
    fs::write(dir.join("AndroidManifest.xml"), manifest(unified))?;
    if unified {
        let mut profiles = String::new();
        for profile in harbor_net::Profile::ALL {
            profiles.push_str(&format!("{} {}\n", profile.name(), profile.genesis()));
        }
        fs::write(dir.join("profiles"), profiles)?;
        fs::write(dir.join("package"), harbor_net::ANDROID_UNIFIED_ID)?;
        fs::write(dir.join("profile"), "unified")?;
    } else {
        fs::write(dir.join("genesis"), harbor_net::GENESIS)?;
        fs::write(dir.join("package"), harbor_net::APPLICATION_ID)?;
        fs::write(dir.join("profile"), harbor_net::NAME)?;
    }
    Ok(())
}
#[test]
fn network_is_install_time_identity() {
    let xml = manifest(false);
    assert!(xml.contains(&format!("package=\"{}\"", harbor_net::APPLICATION_ID)));
    assert!(xml.contains("android:name=\"org.harbor.testnet.Main\""));
    assert!(!xml.contains("Alpha"));
    let unified = manifest(true);
    assert!(unified.contains("package=\"org.harbor.wallet\""));
    assert!(unified.contains("android:label=\"Harbor\""));
    assert!(unified.contains("android:name=\"org.harbor.testnet.NetworkPicker\""));
    assert!(!unified.contains("org.harbor.alpha"));
    assert_eq!(xml.matches("android:exported=\"true\"").count(), 1);
    assert!(xml.contains("android:allowBackup=\"false\""));
    assert!(xml.contains("android:debuggable=\"false\""));
}

#[test]
fn every_android_package_and_dex_floor_is_api_30() {
    let qa_manifest = include_str!("../../../android/qa/AndroidManifest.xml");
    for xml in [manifest(false), manifest(true), qa_manifest.to_owned()] {
        assert!(xml.contains("android:minSdkVersion=\"30\""));
        assert!(!xml.contains("android:minSdkVersion=\"28\""));
    }

    let package_script = include_str!("../../../scripts/package-android.sh");
    assert!(package_script.contains("--min-sdk-version 30"));
    assert!(package_script.contains("--min-api 30"));
    assert!(package_script.contains("minSdkVersion:'30'"));

    let qa_package_script = include_str!("../../../scripts/package-phone-checks.sh");
    assert!(qa_package_script.contains("--min-sdk-version 30"));
    assert!(qa_package_script.contains("--min-api 30"));

    let release_pair = include_str!("../../../android/qa/check-release-pair.sh");
    assert!(release_pair.contains("minSdkVersion:'30'"));
}
