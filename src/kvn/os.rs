//! What upstream's network stack uses of Unix, on Windows too.
//!
//! Upstream runs TUN, WireGuard and the VPNs on Unix only. Their code reads and writes a file
//! descriptor and waits for it with `poll`, so with this in place of `std::os` and `libc` it is
//! the same code on Windows.

#[cfg(unix)]
pub(crate) use std::os::{fd, unix};

#[cfg(unix)]
pub(crate) use ::libc;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::{File, fd, libc, unix};
