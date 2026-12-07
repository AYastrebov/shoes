//! The TUN device of a session.

use std::net::Ipv4Addr;

#[cfg_attr(windows, path = "device/windows.rs")]
#[cfg_attr(unix, path = "device/unix.rs")]
mod platform;

pub(super) use platform::Device;

/// The name of the device on Linux and Windows. macOS chooses one.
#[cfg_attr(target_os = "macos", allow(dead_code))]
const NAME: &str = "shoesd";
const ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
