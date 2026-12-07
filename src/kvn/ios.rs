//! C functions for iOS, next to those in `ffi::ios`. `kvn/swift` wraps both.

use std::{
    ffi::{CStr, CString, c_char, c_int, c_long},
    io,
    sync::Arc,
};

use super::session::{self, Host, StoppedCallback, TrafficCallback};
use crate::tun::FnSocketProtector;

/// Keeps a socket out of the VPN. Returns whether it did.
pub type ShoesProtectCallback = Option<extern "C" fn(fd: c_int) -> bool>;

/// Receives the bytes uploaded and downloaded in this session, about once a second while they
/// change.
pub type ShoesTrafficCallback = Option<extern "C" fn(upload_bytes: u64, download_bytes: u64)>;

/// Receives the reason that a session ended without `shoes_session_stop`. The string is valid
/// during the call.
pub type ShoesStoppedCallback = Option<extern "C" fn(reason: *const c_char)>;

/// Messages can quote what a server or a configuration said, which may contain NUL.
fn c_string(message: &str) -> CString {
    CString::new(message.replace('\0', "\u{fffd}")).unwrap_or_default()
}

/// # Safety
/// `string` must be NULL or a valid null-terminated C string that outlives the result.
unsafe fn borrow<'a>(string: *const c_char) -> Option<&'a str> {
    if string.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(string) }.to_str().ok()
}

/// Start a session and wait until it is up.
///
/// Call `shoes_init` first. Any callback may be NULL. The traffic and stopped callbacks run on a
/// thread of their own, where they may call any of these functions. A call in progress may end
/// after `shoes_session_stop` returns.
///
/// # Arguments
/// * `config_yaml` - The configuration, with a TUN entry
/// * `device_fd` - The TUN device, which replaces the one in the configuration. shoes duplicates
///   it and leaves it open.
///
/// # Returns
/// * The session's ID (> 0), for `shoes_session_stop`
/// * -1 on error; see `shoes_get_last_error`
///
/// # Safety
/// `config_yaml` must be a valid null-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn shoes_session_start(
    config_yaml: *const c_char,
    device_fd: c_int,
    protect: ShoesProtectCallback,
    traffic: ShoesTrafficCallback,
    stopped: ShoesStoppedCallback,
) -> c_long {
    // An empty configuration fails with a message.
    let config = unsafe { borrow(config_yaml) }.unwrap_or_default();
    let host = Host {
        protector: Arc::new(FnSocketProtector::new(move |fd| match protect {
            Some(protect) if !protect(fd) => Err(io::Error::other("socket protection failed")),
            _ => Ok(()),
        })),
        traffic: traffic.map(|traffic| {
            Box::new(move |upload, download| traffic(upload, download)) as TrafficCallback
        }),
        stopped: stopped.map(|stopped| {
            Box::new(move |_, reason: &str| stopped(c_string(reason).as_ptr())) as StoppedCallback
        }),
    };
    session::start(config, Some(device_fd), host).map_or(-1, |id| id as c_long)
}

/// Stop a session. Blocks until it is down, for up to 10 seconds.
///
/// # Returns
/// * true if the TUN device is free, which it also is if there is no such session
/// * false if shoes may still be using it
#[unsafe(no_mangle)]
pub extern "C" fn shoes_session_stop(session: c_long) -> bool {
    session::stop(session)
}

/// Tell the running session that the device's network changed, so that it need not wait for a
/// timeout to find out. Does not block.
///
/// # Returns
/// The number of tunnels that will recover by themselves. Other protocols need a new session.
#[unsafe(no_mangle)]
pub extern "C" fn shoes_network_changed() -> c_int {
    super::hooks::network_changed() as c_int
}

/// Get the reason that the last start failed or the last session ended by itself.
///
/// # Returns
/// A string to free with `shoes_free_string`, or NULL if neither happened.
#[unsafe(no_mangle)]
pub extern "C" fn shoes_get_last_error() -> *mut c_char {
    session::last_error().map_or(std::ptr::null_mut(), |error| c_string(&error).into_raw())
}

/// Get the session's counters: `{"upload_bytes":0,"download_bytes":0}`. More may be added.
///
/// # Returns
/// A string to free with `shoes_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn shoes_get_stats() -> *mut c_char {
    c_string(&session::stats()).into_raw()
}

/// Free a string returned by `shoes_get_last_error` or `shoes_get_stats`.
///
/// # Safety
/// `string` must be NULL, or have come from one of those functions and not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn shoes_free_string(string: *mut c_char) {
    if !string.is_null() {
        drop(unsafe { CString::from_raw(string) });
    }
}

/// Set how much is logged: "off", "error", "warn", "info", "debug" or "trace". The level given to
/// `shoes_init` is the most that can be set.
///
/// # Returns
/// Whether the level is one of those.
///
/// # Safety
/// `log_level` must be a valid null-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn shoes_set_log_level(log_level: *const c_char) -> bool {
    unsafe { borrow(log_level) }.is_some_and(session::set_log_level)
}

/// Get the most that this build can log, as a level of `shoes_set_log_level`. Release builds stop
/// at "info".
///
/// # Returns
/// A static string. Do not free this pointer.
#[unsafe(no_mangle)]
pub extern "C" fn shoes_max_log_level() -> *const c_char {
    session::max_log_level().as_ptr()
}
