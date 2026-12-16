use binder::BinderFeatures;
use mfp_daemon::service::{
    self, BnFingerprint, BnXiaomiFingerprint, Daemon, Fingerprint, XiaomiFingerprint,
};
use mfp_daemon::{hal, loge, logi};
use std::sync::Arc;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--pickup") {
        mfp_daemon::pickup::run_helper();
        return;
    }

    logi!("daemon=start");

    binder::ProcessState::set_thread_pool_max_thread_count(0);

    // Register the display-panel fallback immediately at late_start so
    // SystemUI sees UDFPS type 0x410 (local HBM) before creating keyguard UI.
    // This skips ColorOS OnScreenFingerprintDimLayer without changing the
    // normal local-HBM/touch path.
    mfp_daemon::oplus_fingerprint::register_panel_service();
    binder::ProcessState::start_thread_pool();

    // init writes this marker on sys.boot_completed=1. Avoid reading the
    // boot_status_prop property from this SELinux domain; defer HAL/FOD/touch
    // init until the panel/touch stack is ready (avoids lockscreen touch bugs).
    let _ = std::fs::create_dir_all("/data/misc/mfp");
    let _ = std::fs::remove_file("/data/misc/mfp/.boot_completed");
    let wait_start = Instant::now();
    while !std::path::Path::new("/data/misc/mfp/.boot_completed").exists()
        && wait_start.elapsed() < Duration::from_secs(90)
    {
        thread::sleep(Duration::from_millis(200));
    }
    // Master gate: enabled unless explicitly disabled by the vendor prop.
    loop {
        if !matches!(
            hal::get_prop("persist.sys.oplus.fingerprint").as_deref(),
            Some("0") | Some("false")
        ) {
            break;
        }
        thread::sleep(Duration::from_millis(200));
    }

    let (notify_tx, notify_rx) = mpsc::channel();
    hal::set_notify_sender(notify_tx.clone());
    let hal = hal::Hal::open().map(Arc::new);
    drop(notify_tx);
    let daemon = Daemon::start(hal, notify_rx);
    mfp_daemon::oplus_fingerprint::start(daemon.clone());
    mfp_daemon::pickup::start();

    let fingerprint =
        BnFingerprint::new_binder(Fingerprint::new(daemon.clone()), BinderFeatures::default());
    if let Err(e) =
        binder::register_lazy_service(service::FINGERPRINT_SERVICE, fingerprint.as_binder())
    {
        loge!("service=register-error name={} err={e:?}", service::FINGERPRINT_SERVICE);
        return;
    }

    binder::force_lazy_services_persist(true);

    if daemon.has_hal() {
        let xiaomi = BnXiaomiFingerprint::new_binder(
            XiaomiFingerprint::new(daemon.clone()),
            BinderFeatures::default(),
        );
        if let Err(e) = binder::add_service(service::XIAOMI_SERVICE, xiaomi.as_binder()) {
            loge!("service=register-error name={} err={e:?}", service::XIAOMI_SERVICE);
        }
    }

    logi!("daemon=ready");
    binder::ProcessState::join_thread_pool();
}
