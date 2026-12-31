//! Bridges Rust's `log` facade to the host's C callback.
//!
//! Differences from the old GUI logger:
//!
//! * It no longer **parses** log lines to infer connection state or RTT.
//!   That was load-bearing behaviour keyed on message wording; state now
//!   comes from the backend explicitly and counters from `Backend::counters`.
//! * The callback pointer lives behind an atomic rather than a `static mut`,
//!   so `fcae_shutdown` racing an engine thread's log call is defined.

use std::cell::Cell;
use std::ffi::{c_void, CString};
use std::sync::atomic::{AtomicPtr, AtomicU8, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// General log messages stay short; Psiphon notices have a separate larger limit.
const MAX_MSG: usize = 512;

thread_local! {
    /// Epoch milliseconds of the record being delivered on this thread. The
    /// host reads it from inside its log callback through
    /// `fcae_log_event_timestamp_ms`, and `crash_log::record_log_at` writes the
    /// same instant into logs.txt, so the file and the UI agree to the second.
    static EVENT_TS_MS: Cell<u64> = const { Cell::new(0) };
}

/// Restores the previous value so nested or re-entrant log calls on one
/// thread never expose each other's timestamps.
struct EventTsGuard(u64);
impl EventTsGuard {
    fn set(ms: u64) -> Self {
        let previous = EVENT_TS_MS.with(|cell| cell.replace(ms));
        EventTsGuard(previous)
    }
}
impl Drop for EventTsGuard {
    fn drop(&mut self) {
        EVENT_TS_MS.with(|cell| cell.set(self.0));
    }
}

/// Counts an in-flight callback; released even if the host callback panics.
struct ActiveCall;
impl ActiveCall {
    fn enter() -> Self {
        ACTIVE_CALLS.fetch_add(1, Ordering::SeqCst);
        ActiveCall
    }
}
impl Drop for ActiveCall {
    fn drop(&mut self) {
        ACTIVE_CALLS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Epoch milliseconds of the log record being delivered on this thread, or 0
/// outside a callback. Lock-free so the host can call it from the callback.
pub(crate) fn event_timestamp_ms() -> u64 {
    EVENT_TS_MS.with(|cell| cell.get())
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

/// Local wall-clock `HH:MM:SS` for an epoch-millisecond instant. One helper for
/// the log-file prefix and the C++ writers so the formats cannot drift.
pub(crate) fn format_local_hms(ms: u64) -> [u8; 8] {
    let (hour, minute, second) = local_hms_parts(ms);
    let mut out = *b"00:00:00";
    out[0] = b'0' + hour / 10;
    out[1] = b'0' + hour % 10;
    out[3] = b'0' + minute / 10;
    out[4] = b'0' + minute % 10;
    out[6] = b'0' + second / 10;
    out[7] = b'0' + second % 10;
    out
}

#[cfg(unix)]
fn local_hms_parts(ms: u64) -> (u8, u8, u8) {
    let seconds = (ms / 1000).min(i64::MAX as u64) as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&seconds, &mut tm) }.is_null() {
        return (0, 0, 0);
    }
    (
        tm.tm_hour.clamp(0, 23) as u8,
        tm.tm_min.clamp(0, 59) as u8,
        tm.tm_sec.clamp(0, 59) as u8,
    )
}

#[cfg(windows)]
fn local_hms_parts(ms: u64) -> (u8, u8, u8) {
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct WinSystemTime {
        year: u16, month: u16, day_of_week: u16, day: u16,
        hour: u16, minute: u16, second: u16, milliseconds: u16,
    }
    #[repr(C)]
    struct FileTime { low: u32, high: u32 }
    #[link(name = "kernel32")]
    extern "system" {
        fn FileTimeToSystemTime(file_time: *const FileTime, out: *mut WinSystemTime) -> i32;
        fn SystemTimeToTzSpecificLocalTime(tz: *const c_void, utc: *const WinSystemTime, local: *mut WinSystemTime) -> i32;
    }
    // Windows FILETIME counts 100 ns ticks from 1601-01-01 UTC.
    let ticks = ms.saturating_add(11_644_473_600_000).saturating_mul(10_000);
    let file_time = FileTime { low: ticks as u32, high: (ticks >> 32) as u32 };
    let mut utc = WinSystemTime::default();
    let mut local = WinSystemTime::default();
    unsafe {
        if FileTimeToSystemTime(&file_time, &mut utc) == 0
            || SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) == 0 {
            return (0, 0, 0);
        }
    }
    (
        local.hour.min(23) as u8,
        local.minute.min(59) as u8,
        local.second.min(59) as u8,
    )
}

static CALLBACK: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static USER_DATA: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static MAX_LEVEL: AtomicU8 = AtomicU8::new(fcae_abi::FcaeLogLevel::Info as u8);
static FIREFOX_LEVEL: AtomicU8 = AtomicU8::new(0);
static URNETWORK_LEVEL: AtomicU8 = AtomicU8::new(0);

static ACTIVE_CALLS: AtomicUsize = AtomicUsize::new(0);

type RawCb = unsafe extern "C" fn(fcae_abi::FcaeLogLevel, *const std::ffi::c_char, *mut c_void);

struct FcaeLogger;

impl log::Log for FcaeLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        if let Some(max) = backend_level(metadata.target()) {
            return max != 0 && level_to_u8(metadata.level()) <= max;
        }
        let max = MAX_LEVEL.load(Ordering::Relaxed);
        metadata.target() == fcae_runtime::proxy_cores::CORE_LOG_TARGET
            || level_to_u8(metadata.level()) <= max
    }

    fn log(&self, record: &log::Record) {
        if !self.enabled(record.metadata()) {
            return;
        }

        // Track in-flight callbacks so uninstall() can synchronize cleanly
        let _active = ActiveCall::enter();
        // One timestamp per record: written to the log file and handed to the
        // host callback, so both show the same second even across midnight.
        let ts_ms = now_ms();
        let _ts_guard = EventTsGuard::set(ts_ms);

        let ptr = CALLBACK.load(Ordering::SeqCst);
        let ud = USER_DATA.load(Ordering::SeqCst);

        let mut msg = record.args().to_string();
        if backend_level(record.target()).is_some() { msg = redact_backend(&msg); }
        let limit = if msg.starts_with("[psiphon] {") { 1024 * 1024 } else { MAX_MSG };
        if msg.len() > limit {
            let mut end = limit;
            while end > 0 && !msg.is_char_boundary(end) {
                end -= 1;
            }
            msg.truncate(end);
            msg.push('…');
        }
        // Interior NULs would truncate the C string; replace them.
        let msg = msg.replace('\0', "?");
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        crate::crash_log::record_log_at(&msg, ts_ms);

        if !ptr.is_null() {
            // SAFETY: only ever stored from `install` with a valid fn pointer.
            let cb: RawCb = unsafe { std::mem::transmute(ptr) };
            if let Ok(c) = CString::new(msg) {
                unsafe { cb(abi_level(record.level()), c.as_ptr(), ud) };
            }
        }
    }

    fn flush(&self) {}
}

pub fn set_backend_level(backend: u32, level: u8) {
    match backend {
        2 => FIREFOX_LEVEL.store(level.min(4), Ordering::Relaxed),
        6 => URNETWORK_LEVEL.store(level.min(4), Ordering::Relaxed),
        _ => {},
    }
}
fn backend_level(target: &str) -> Option<u8> {
    if target == "fcae_firefox" || target.starts_with("fcae_firefox::")
        || target == "fcae_firefox_bridge" || target.starts_with("fcae_firefox_bridge::") {
        Some(FIREFOX_LEVEL.load(Ordering::Relaxed))
    } else if target == "fcae.urnetwork" || target.starts_with("fcae_bridge_tun2socks::urnetwork") {
        Some(URNETWORK_LEVEL.load(Ordering::Relaxed))
    } else { None }
}
fn redact_backend(message: &str) -> String {
    let lower = message.to_ascii_lowercase();
    let stop = ["authorization", "password", "bearer ", "token", "jwt", "secret",
        "verification_code", "auth_code", "message=", "message:"]
        .iter().filter_map(|key| lower.find(key)).min().unwrap_or(message.len());
    let mut output = message[..stop].split_whitespace().map(|word| {
        if word.contains('@') || word.contains("eyJ")
            || word.split(|c: char| !c.is_ascii_hexdigit()).any(|part| part.len() >= 32) {
            "[redacted]"
        } else { word }
    }).collect::<Vec<_>>().join(" ");
    if stop < message.len() { output.push_str(" [sensitive details omitted]"); }
    output
}

fn level_to_u8(l: log::Level) -> u8 {
    match l {
        log::Level::Error => 1,
        log::Level::Warn => 2,
        log::Level::Info => 3,
        log::Level::Debug => 4,
        log::Level::Trace => 5,
    }
}

fn abi_level(l: log::Level) -> fcae_abi::FcaeLogLevel {
    match l {
        log::Level::Error => fcae_abi::FcaeLogLevel::Error,
        log::Level::Warn => fcae_abi::FcaeLogLevel::Warn,
        log::Level::Info => fcae_abi::FcaeLogLevel::Info,
        _ => fcae_abi::FcaeLogLevel::Debug,
    }
}

static LOGGER: FcaeLogger = FcaeLogger;

/// Install the host callback and register the global logger (once).
pub fn install(cb: fcae_abi::FcaeLogCallback, user_data: *mut c_void, max_level: fcae_abi::FcaeLogLevel) {
    USER_DATA.store(user_data, Ordering::SeqCst);
    MAX_LEVEL.store(max_level as u8, Ordering::SeqCst);
    CALLBACK.store(
        cb.map(|f| f as *mut c_void).unwrap_or(std::ptr::null_mut()),
        Ordering::SeqCst,
    );

    // `set_logger` can only succeed once per process; ignore a second
    // attempt (e.g. init → shutdown → init).
    let _ = log::set_logger(&LOGGER);
    // Keep core Debug records reachable; enabled() still filters general logs.
    log::set_max_level(log::LevelFilter::Debug);
}

/// Detach the host callback and wait for in-flight callbacks. Desktop
/// diagnostic logging remains active after the callback is detached.
pub fn uninstall() {
    CALLBACK.store(std::ptr::null_mut(), Ordering::SeqCst);
    USER_DATA.store(std::ptr::null_mut(), Ordering::SeqCst);

    // Spin/yield until any callback already past the null check has completed
    while ACTIVE_CALLS.load(Ordering::SeqCst) > 0 {
        std::thread::yield_now();
    }
}
