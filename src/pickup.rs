use crate::{logi, logw};
use std::ffi::{CStr, CString};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::raw::{c_char, c_int, c_void};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::ptr;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

const HELPER_DIR: &str = "/data/misc/mfp";
const HELPER: &str = "/data/misc/mfp/mfp-pickup";
const RETRY_MIN: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(60);

pub fn start() {
    let _ = thread::Builder::new()
        .name("native-pickup".into())
        .spawn(run);
}

fn run() {
    let mut retry = RETRY_MIN;
    loop {
        if let Err(e) = install_self() {
            logw!("native-pickup helper=install-error err={e} path={HELPER}");
            thread::sleep(retry);
            retry = (retry * 2).min(RETRY_MAX);
            continue;
        }
        logi!("native-pickup helper=spawn path={HELPER}");
        let mut child = match Command::new(HELPER)
            .arg("--pickup")
            .arg("--child")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(e) => {
                logw!("native-pickup helper=spawn-error err={e} path={HELPER}");
                retry = (retry * 2).min(RETRY_MAX);
                thread::sleep(retry);
                continue;
            }
        };
        let spawned_at = Instant::now();
        match wait_for_exit(&mut child) {
            Ok(status) => {
                logw!("native-pickup helper=exit status={status}");
                if spawned_at.elapsed() >= Duration::from_secs(60) {
                    retry = RETRY_MIN;
                } else {
                    retry = (retry * 2).min(RETRY_MAX);
                }
            }
            Err(e) => {
                logw!("native-pickup helper=wait-error err={e} path={HELPER}");
                retry = (retry * 2).min(RETRY_MAX);
            }
        }
        thread::sleep(retry);
    }
}

fn wait_for_exit(child: &mut Child) -> io::Result<ExitStatus> {
    let pid = child.id() as libc::pid_t;
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as c_int;
    if fd < 0 {
        return child.wait();
    }

    let mut pollfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let rc = unsafe { libc::poll(&mut pollfd, 1, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            unsafe { libc::close(fd) };
            return child.wait();
        }
        unsafe { libc::close(fd) };
        return child.wait();
    }
}

fn install_self() -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::create_dir_all(HELPER_DIR)?;
    let mut dir_perms = std::fs::metadata(HELPER_DIR)?.permissions();
    dir_perms.set_mode(0o755);
    std::fs::set_permissions(HELPER_DIR, dir_perms)?;

    let source_len = std::fs::metadata("/proc/self/exe")?.len();
    if let Ok(meta) = std::fs::metadata(HELPER) {
        if meta.is_file() && meta.len() == source_len {
            let mut file_perms = meta.permissions();
            file_perms.set_mode(0o755);
            let _ = std::fs::set_permissions(HELPER, file_perms);
            return Ok(());
        }
    }

    // Copy in place. Renaming a temp file over an existing helper needs
    // dir remove_name, which enforcing SELinux may deny.
    std::fs::copy("/proc/self/exe", HELPER)?;
    let mut file_perms = std::fs::metadata(HELPER)?.permissions();
    file_perms.set_mode(0o755);
    std::fs::set_permissions(HELPER, file_perms)?;
    Ok(())
}

const PICKUP_TYPE: c_int = 33171036;
const PICKUP_GESTURE_TYPE: c_int = 25;
const PACKAGE: &str = "com.oplus.fingerprint";
const WAKE_KEYCODE: &str = "224";
const AOD_GESTURE_KEYCODE: &str = "134";
const BACKLIGHT_BRIGHTNESS: &str = "/sys/class/backlight/panel0-backlight/brightness";
const DOZE_BRIGHTNESS: &str = "/sys/class/mi_display/disp-DSI-0/doze_brightness";
const WAKE_LOCK_PATH: &str = "/sys/power/wake_lock";
const WAKE_UNLOCK_PATH: &str = "/sys/power/wake_unlock";
const WAKE_LOCK_NAME: &str = "mfp_aod_wake";
const WAKE_LOCK_TIMEOUT_NS: u64 = 2_000_000_000;
const SETTINGS_CACHE_TTL: Duration = Duration::from_secs(10);
const EMPTY_POLL_SPIN_WINDOW: Duration = Duration::from_secs(1);
const EV_KEY: u16 = 1;
const KEY_GOTO: u16 = 0x0162;
const SINGLE_TAP_DEBOUNCE: Duration = Duration::from_millis(500);
const EVENT_RATE_US: c_int = 1_000_000;
const WAKE_DEBOUNCE: Duration = Duration::from_secs(2);
const ALOOPER_PREPARE_ALLOW_NON_CALLBACKS: c_int = 1;
const ALOOPER_POLL_WAKE: c_int = -1;
const ALOOPER_POLL_CALLBACK: c_int = -2;
const ALOOPER_POLL_TIMEOUT: c_int = -3;
const ALOOPER_POLL_ERROR: c_int = -4;
const ALOOPER_EVENT_ERROR: c_int = 1 << 2;
const ALOOPER_EVENT_HANGUP: c_int = 1 << 3;

struct CachedSettings {
    wake: bool,
    aod: bool,
    updated_at: Instant,
}

static SETTINGS_CACHE: Mutex<Option<CachedSettings>> = Mutex::new(None);

#[repr(C)]
struct ASensorEvent {
    version: i32,
    sensor: i32,
    type_: i32,
    reserved0: i32,
    timestamp: i64,
    data: [f32; 16],
    flags: u32,
    reserved1: [i32; 3],
}

enum ASensorManager {}
enum ASensor {}
enum ASensorEventQueue {}
enum ALooper {}

type ALooperCallbackFunc = Option<unsafe extern "C" fn(c_int, c_int, *mut c_void) -> c_int>;

struct AndroidApi {
    get_instance: unsafe extern "C" fn(*const c_char) -> *mut ASensorManager,
    get_sensor: unsafe extern "C" fn(*mut ASensorManager, c_int, bool) -> *const ASensor,
    create_queue: unsafe extern "C" fn(
        *mut ASensorManager,
        *mut ALooper,
        c_int,
        ALooperCallbackFunc,
        *mut c_void,
    ) -> *mut ASensorEventQueue,
    enable_sensor: unsafe extern "C" fn(*mut ASensorEventQueue, *const ASensor) -> c_int,
    set_rate: unsafe extern "C" fn(*mut ASensorEventQueue, *const ASensor, c_int) -> c_int,
    get_events:
        unsafe extern "C" fn(*mut ASensorEventQueue, *mut ASensorEvent, usize) -> isize,
    get_handle: unsafe extern "C" fn(*const ASensor) -> c_int,
    looper_prepare: unsafe extern "C" fn(c_int) -> *mut ALooper,
    looper_poll: unsafe extern "C" fn(
        c_int,
        *mut c_int,
        *mut c_int,
        *mut *mut c_void,
    ) -> c_int,
}

impl AndroidApi {
    fn load() -> Option<Self> {
        let handle = unsafe {
            libc::dlopen(
                c"libandroid.so".as_ptr(),
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            )
        };
        if handle.is_null() {
            logw!("native-pickup dlopen=error err={}", dlerror());
            return None;
        }

        unsafe {
            Some(Self {
                get_instance: symbol(handle, c"ASensorManager_getInstanceForPackage")?,
                get_sensor: symbol(handle, c"ASensorManager_getDefaultSensorEx")?,
                create_queue: symbol(handle, c"ASensorManager_createEventQueue")?,
                enable_sensor: symbol(handle, c"ASensorEventQueue_enableSensor")?,
                set_rate: symbol(handle, c"ASensorEventQueue_setEventRate")?,
                get_events: symbol(handle, c"ASensorEventQueue_getEvents")?,
                get_handle: symbol(handle, c"ASensor_getHandle")?,
                looper_prepare: symbol(handle, c"ALooper_prepare")?,
                looper_poll: symbol(handle, c"ALooper_pollOnce")?,
            })
        }
    }
}

pub fn run_helper() {
    if std::env::args().any(|arg| arg == "--child") {
        unsafe {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
            if libc::getppid() == 1 {
                return;
            }
        }
    }

    start_single_tap_monitor();

    let Some(api) = AndroidApi::load() else {
        return;
    };
    let package = match CString::new(PACKAGE) {
        Ok(value) => value,
        Err(_) => return,
    };

    let manager = unsafe { (api.get_instance)(package.as_ptr()) };
    if manager.is_null() {
        logw!("native-pickup sensor=no-manager");
        return;
    }

    let mut sensor_type = PICKUP_TYPE;
    let mut sensor = unsafe { (api.get_sensor)(manager, PICKUP_TYPE, true) };
    if sensor.is_null() {
        sensor = unsafe { (api.get_sensor)(manager, PICKUP_GESTURE_TYPE, true) };
        sensor_type = PICKUP_GESTURE_TYPE;
    }
    if sensor.is_null() {
        logw!(
            "native-pickup sensor=missing type={PICKUP_TYPE} fallback={PICKUP_GESTURE_TYPE}"
        );
        return;
    }
    let handle = unsafe { (api.get_handle)(sensor) };

    let looper = unsafe { (api.looper_prepare)(ALOOPER_PREPARE_ALLOW_NON_CALLBACKS) };
    if looper.is_null() {
        logw!("native-pickup sensor=no-looper");
        return;
    }

    let queue =
        unsafe { (api.create_queue)(manager, looper, 1, None, ptr::null_mut()) };
    if queue.is_null() {
        logw!("native-pickup sensor=no-queue");
        return;
    }

    let rc = unsafe { (api.enable_sensor)(queue, sensor) };
    if rc < 0 {
        logw!("native-pickup sensor=enable-error rc={rc}");
        return;
    }
    unsafe { (api.set_rate)(queue, sensor, EVENT_RATE_US) };
    logi!("native-pickup sensor=ready handle={handle} type={sensor_type}");

    let mut last = Instant::now() - WAKE_DEBOUNCE;
    let mut empty_polls: u32 = 0;
    let mut last_empty_poll: Option<Instant> = None;
    let _ = get_settings();
    loop {
        let mut out_events: c_int = 0;
        let ident = unsafe {
            (api.looper_poll)(-1, ptr::null_mut(), &mut out_events, ptr::null_mut())
        };
        if ident == ALOOPER_POLL_ERROR {
            logw!("native-pickup sensor=poll-error");
            thread::sleep(Duration::from_secs(1));
            continue;
        }
        if ident == ALOOPER_POLL_WAKE
            || ident == ALOOPER_POLL_CALLBACK
            || ident == ALOOPER_POLL_TIMEOUT
        {
            // Normal looper wakeup / suspend EINTR — never treat as sensor disconnect.
            continue;
        }
        if (out_events & (ALOOPER_EVENT_ERROR | ALOOPER_EVENT_HANGUP)) != 0 {
            logw!("native-pickup sensor=hangup events={out_events:#x} reconnect");
            return;
        }

        let mut got_event = false;
        let mut read_err = false;
        loop {
            let mut event: ASensorEvent = unsafe { std::mem::zeroed() };
            let count = unsafe { (api.get_events)(queue, &mut event, 1) };
            if count < 0 {
                read_err = true;
                break;
            }
            if count == 0 {
                break;
            }
            got_event = true;
            if event.type_ == sensor_type {
                if event.data[0] != 1.0 {
                    logi!("native-pickup ignore data0={:.1}", event.data[0]);
                    continue;
                }
                let now = Instant::now();
                if now.duration_since(last) >= WAKE_DEBOUNCE {
                    last = now;
                    on_pickup();
                }
            }
        }

        if read_err {
            logw!("native-pickup sensor=read-error reconnect");
            return;
        }
        if got_event {
            empty_polls = 0;
            last_empty_poll = None;
        } else {
            let now = Instant::now();
            if last_empty_poll
                .map(|prev| now.duration_since(prev) <= EMPTY_POLL_SPIN_WINDOW)
                .unwrap_or(false)
            {
                empty_polls = empty_polls.saturating_add(1);
            } else {
                empty_polls = 1;
            }
            last_empty_poll = Some(now);
            if empty_polls >= 20 {
                logw!(
                    "native-pickup sensor=disconnected ident={ident} events={out_events:#x} reconnect"
                );
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
}

fn acquire_wake_lock() {
    let payload = format!("{WAKE_LOCK_NAME} {WAKE_LOCK_TIMEOUT_NS}\n");
    if let Err(e) = fs::write(WAKE_LOCK_PATH, payload) {
        logw!("native-pickup wake_lock=error err={e}");
    }
}

fn release_wake_lock() {
    let _ = fs::write(WAKE_UNLOCK_PATH, format!("{WAKE_LOCK_NAME}\n"));
}

fn on_pickup() {
    // Hold a short kernel-timed wakelock so s2idle autosleep cannot freeze us
    // before settings/input complete. Released immediately if skipped.
    acquire_wake_lock();

    let (wake, aod) = get_settings();
    if wake {
        logi!("native-pickup trigger wake=key");
        send_keyevent(WAKE_KEYCODE, "wake");
        return;
    }

    if !aod {
        logi!("native-pickup trigger wake=disabled aod=disabled");
        release_wake_lock();
        return;
    }

    if !is_screen_off() {
        logi!("native-pickup trigger wake=disabled aod=skip-screen-on");
        release_wake_lock();
        return;
    }

    logi!("native-pickup trigger wake=disabled aod=key");
    send_keyevent(AOD_GESTURE_KEYCODE, "aod");
    ensure_aod_doze_brightness();
}

fn ensure_aod_doze_brightness() {
    // Non-1Hz AOD themes (e.g. Workshop/Wallpaper AOD) do not call feature 195
    // (enableLTPOAod), leaving Xiaomi's panel doze_brightness at 0 in DOZE.
    // Wait briefly for DreamService -> mi_disp DOZE transition, then apply
    // doze_brightness if still 0 while screen backlight is off.
    let _ = thread::Builder::new()
        .name("aod-doze-guard".into())
        .spawn(|| {
            thread::sleep(Duration::from_millis(350));
            if !is_screen_off() {
                return;
            }
            let doze_bl = fs::read_to_string(DOZE_BRIGHTNESS)
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok())
                .unwrap_or(0);
            if doze_bl == 0 {
                crate::xiaomi_display::aod_doze();
            }
        });
}

fn send_keyevent(keycode: &str, label: &str) {
    let result = Command::new("/system/bin/input")
        .args(["keyevent", keycode])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match result {
        Ok(status) if status.success() => logi!("native-pickup {label}=ok"),
        Ok(status) => logw!("native-pickup {label}=fail status={status}"),
        Err(e) => logw!("native-pickup {label}=error err={e}"),
    }
}

fn get_settings() -> (bool, bool) {
    if let Ok(guard) = SETTINGS_CACHE.lock() {
        if let Some(cached) = guard.as_ref() {
            if cached.updated_at.elapsed() < SETTINGS_CACHE_TTL {
                return (cached.wake, cached.aod);
            }
        }
    }

    let wake = wake_enabled();
    let aod = aod_enabled();
    if let Ok(mut guard) = SETTINGS_CACHE.lock() {
        *guard = Some(CachedSettings {
            wake,
            aod,
            updated_at: Instant::now(),
        });
    }
    (wake, aod)
}

fn wake_enabled() -> bool {
    read_setting("secure", "oplus_customize_gesture_wake_up_arouse")
        .or_else(|| read_setting("global", "ambient_tilt_to_wake"))
        .unwrap_or(true)
}

fn aod_enabled() -> bool {
    let enabled = read_setting("secure", "Setting_AodEnable").unwrap_or(false);
    let switch = read_setting("secure", "Setting_AodSwitchEnable").unwrap_or(true);
    enabled && switch
}

fn is_screen_off() -> bool {
    std::fs::read_to_string(BACKLIGHT_BRIGHTNESS)
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .map(|b| b == 0)
        .unwrap_or(false)
}

fn start_single_tap_monitor() {
    let _ = thread::Builder::new()
        .name("single-tap-aod".into())
        .spawn(run_single_tap_monitor);
}

fn run_single_tap_monitor() {
    for attempt in 0..10 {
        if crate::touchfeature::set_aod_mode(true) {
            logi!("single-tap touch-aod=enabled");
            break;
        }
        if attempt == 9 {
            logw!("single-tap touch-aod=enable-failed");
        } else {
            thread::sleep(Duration::from_secs(2));
        }
    }

    let Some(path) = find_touch_event_path() else {
        logw!("single-tap evdev=missing");
        return;
    };

    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&path)
    {
        Ok(file) => file,
        Err(e) => {
            logw!("single-tap evdev=open-error path={path} err={e}");
            return;
        }
    };

    let mut buf = [0u8; 24 * 16];
    while let Ok(n) = file.read(&mut buf) {
        if n == 0 {
            break;
        }
    }

    let epfd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    if epfd < 0 {
        logw!(
            "single-tap epoll=create-error path={path} err={}",
            io::Error::last_os_error()
        );
        return;
    }

    let mut ev = libc::epoll_event {
        events: (libc::EPOLLIN | libc::EPOLLWAKEUP) as u32,
        u64: file.as_raw_fd() as u64,
    };
    let mut wakeup_armed = true;
    if unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, file.as_raw_fd(), &mut ev) } < 0 {
        wakeup_armed = false;
        ev.events = libc::EPOLLIN as u32;
        if unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, file.as_raw_fd(), &mut ev) } < 0 {
            logw!(
                "single-tap epoll=add-error path={path} err={}",
                io::Error::last_os_error()
            );
            unsafe { libc::close(epfd) };
            return;
        }
    }

    logi!(
        "single-tap evdev=ready path={path} key={KEY_GOTO:#x} epoll_wakeup={wakeup_armed}"
    );

    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 4];
    let mut last = Instant::now() - SINGLE_TAP_DEBOUNCE;

    loop {
        let ret = unsafe { libc::epoll_wait(epfd, events.as_mut_ptr(), events.len() as c_int, -1) };
        if ret < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            logw!("single-tap evdev=epoll-error path={path} err={e}");
            thread::sleep(Duration::from_secs(1));
            continue;
        }
        if ret == 0 {
            continue;
        }

        let revents = events[0].events as i32;
        if (revents & (libc::EPOLLERR | libc::EPOLLHUP)) != 0 {
            logw!("single-tap evdev=hangup path={path}");
            unsafe { libc::close(epfd) };
            return;
        }
        if (revents & libc::EPOLLIN) == 0 {
            continue;
        }

        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    for event in buf[..n].chunks_exact(24) {
                        let typ = u16::from_ne_bytes([event[16], event[17]]);
                        let code = u16::from_ne_bytes([event[18], event[19]]);
                        let value =
                            i32::from_ne_bytes([event[20], event[21], event[22], event[23]]);
                        if typ == EV_KEY && code == KEY_GOTO && value == 1 {
                            let now = Instant::now();
                            if now.duration_since(last) >= SINGLE_TAP_DEBOUNCE {
                                last = now;
                                on_single_tap();
                            }
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    logw!("single-tap evdev=read-error path={path} err={e}");
                    thread::sleep(Duration::from_secs(1));
                    break;
                }
            }
        }
    }
}

fn on_single_tap() {
    if !is_screen_off() {
        logi!("single-tap trigger aod=skip-screen-on");
        return;
    }

    // Hold a short kernel-timed wakelock so s2idle autosleep cannot freeze us
    // before settings/input complete. Released immediately if AOD is disabled.
    acquire_wake_lock();

    let (_, aod) = get_settings();
    if !aod {
        logi!("single-tap trigger aod=disabled");
        release_wake_lock();
        return;
    }

    logi!("single-tap trigger aod=key");
    send_keyevent(AOD_GESTURE_KEYCODE, "single-tap-aod");
    ensure_aod_doze_brightness();
}

fn find_touch_event_path() -> Option<String> {
    if let Ok(text) = fs::read_to_string("/proc/bus/input/devices") {
        let mut name = String::new();
        let mut handlers = String::new();
        for line in text.lines().chain(std::iter::once("")) {
            if line.is_empty() {
                let lower = name.to_ascii_lowercase();
                if lower.contains("goodix")
                    || lower.contains("fts")
                    || lower.contains("focaltech")
                    || lower.contains("touchscreen")
                {
                    if let Some(event) =
                        handlers.split_whitespace().find(|h| h.starts_with("event"))
                    {
                        return Some(format!("/dev/input/{event}"));
                    }
                }
                name.clear();
                handlers.clear();
            } else if let Some(value) = line.strip_prefix("N: Name=") {
                name = value.trim_matches('"').to_string();
            } else if let Some(value) = line.strip_prefix("H: Handlers=") {
                handlers = value.to_string();
            }
        }
    }
    let fallback = "/dev/input/event7";
    Path::new(fallback).exists().then(|| fallback.to_string())
}

fn read_setting(namespace: &str, key: &str) -> Option<bool> {
    let output = Command::new("/system/bin/settings")
        .args(["get", namespace, key])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }

    let value = String::from_utf8_lossy(&output.stdout);
    match value.trim() {
        "1" | "true" => Some(true),
        "0" | "false" => Some(false),
        _ => None,
    }
}

unsafe fn symbol<T: Copy>(handle: *mut c_void, name: &CStr) -> Option<T> {
    let ptr = unsafe { libc::dlsym(handle, name.as_ptr()) };
    if ptr.is_null() {
        None
    } else {
        Some(unsafe { std::mem::transmute_copy(&ptr) })
    }
}

fn dlerror() -> String {
    let ptr = unsafe { libc::dlerror() };
    if ptr.is_null() {
        return "unknown".to_string();
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned()
}
