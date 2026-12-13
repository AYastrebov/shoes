//! What KVN, a VPN client, needs on top of upstream's library interface.
//!
//! This is the fork's own code; upstream has none of it. Upstream's exports in `ffi` stay as they
//! are, and these add to them under other names, so that rebasing means keeping a few one-line
//! calls to [`hooks`] rather than merging two versions of the same functions. `kvn/README.md`
//! lists those calls.

mod chain;
pub(crate) use chain::{ChainVerifier, verify_server_cert};
#[cfg_attr(not(any(target_os = "android", target_os = "ios")), allow(dead_code))]
pub(crate) mod hooks;
pub(crate) mod os;
mod user_id;
pub(crate) use user_id::parse_user_id;

#[cfg(any(target_os = "android", target_os = "ios", feature = "ffi"))]
mod rotating_file;
#[cfg(any(target_os = "android", target_os = "ios", feature = "ffi"))]
pub(crate) use rotating_file::RotatingFile;

#[cfg(target_os = "android")]
mod android;
#[cfg(all(
    feature = "ffi",
    any(target_os = "linux", target_os = "macos", windows)
))]
pub mod desktop;
#[cfg(any(target_os = "ios", all(test, unix, feature = "ffi")))]
mod ios;
#[cfg(any(target_os = "android", target_os = "ios", feature = "ffi"))]
#[cfg_attr(not(any(target_os = "android", target_os = "ios")), allow(dead_code))]
mod session;

// It reads configs through load_config_str, which exists only where KVN builds
// the engine: on Android and iOS, or with `ffi`.
#[cfg(all(
    test,
    unix,
    any(target_os = "android", target_os = "ios", feature = "ffi")
))]
mod config_tests;
#[cfg(all(test, unix))]
mod refusal_tests;
