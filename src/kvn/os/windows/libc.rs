//! The part of `libc` that upstream's network stack uses, for our file descriptors.
//!
//! Errors are Windows' own: `last_os_error` gives them, and `ErrorKind` understands them.

#![allow(non_camel_case_types, dead_code)]

use std::{
    io, slice,
    time::{Duration, Instant},
};

use windows_sys::Win32::{
    Foundation::{
        ERROR_GEN_FAILURE, ERROR_INVALID_HANDLE, ERROR_IO_DEVICE, ERROR_NOT_ENOUGH_MEMORY,
        ERROR_PRIVILEGE_NOT_HELD, SetLastError, WAIT_FAILED,
    },
    Networking::WinSock,
    System::Threading::{INFINITE, WaitForMultipleObjects},
};

use super::{fd::RawFd, find};

pub(crate) use ::libc::{c_int, c_void};
pub(crate) type nfds_t = u32;

pub(crate) const EBADF: c_int = ERROR_INVALID_HANDLE as c_int;
pub(crate) const EIO: c_int = ERROR_IO_DEVICE as c_int;
pub(crate) const ENOMEM: c_int = ERROR_NOT_ENOUGH_MEMORY as c_int;
pub(crate) const EACCES: c_int = WinSock::WSAEACCES;
pub(crate) const EADDRNOTAVAIL: c_int = WinSock::WSAEADDRNOTAVAIL;
pub(crate) const EAFNOSUPPORT: c_int = WinSock::WSAEAFNOSUPPORT;
/// What a UDP socket reports when a peer's port is closed.
pub(crate) const ECONNREFUSED: c_int = WinSock::WSAECONNRESET;
pub(crate) const EHOSTDOWN: c_int = WinSock::WSAEHOSTDOWN;
pub(crate) const EHOSTUNREACH: c_int = WinSock::WSAEHOSTUNREACH;
pub(crate) const EINVAL: c_int = WinSock::WSAEINVAL;
pub(crate) const EMSGSIZE: c_int = WinSock::WSAEMSGSIZE;
pub(crate) const ENETDOWN: c_int = WinSock::WSAENETDOWN;
pub(crate) const ENETUNREACH: c_int = WinSock::WSAENETUNREACH;
pub(crate) const ENOBUFS: c_int = WinSock::WSAENOBUFS;
/// No socket reports this.
pub(crate) const EPERM: c_int = ERROR_PRIVILEGE_NOT_HELD as c_int;

pub(crate) const F_GETFD: c_int = 1;

pub(crate) const POLLIN: i16 = 1;
pub(crate) const POLLERR: i16 = 2;
pub(crate) const POLLHUP: i16 = 4;
pub(crate) const POLLNVAL: i16 = 8;

#[derive(Clone, Copy)]
pub(crate) struct pollfd {
    pub fd: RawFd,
    pub events: i16,
    pub revents: i16,
}

pub(crate) struct iovec {
    pub iov_base: *mut c_void,
    pub iov_len: usize,
}

fn fail(code: u32) -> isize {
    unsafe { SetLastError(code) };
    -1
}

fn finish(result: io::Result<usize>) -> isize {
    match result {
        Ok(length) => length as isize,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            fail(WinSock::WSAEWOULDBLOCK as u32)
        }
        Err(error) => {
            log::debug!("TUN device: {error}");
            fail(
                error
                    .raw_os_error()
                    .map_or(ERROR_GEN_FAILURE, |code| code as u32),
            )
        }
    }
}

/// Finds out whether a descriptor is open, which is all that upstream asks here.
pub(crate) unsafe fn fcntl(fd: RawFd, _: c_int) -> c_int {
    match find(fd) {
        Some(_) => 0,
        None => fail(ERROR_INVALID_HANDLE) as c_int,
    }
}

pub(crate) unsafe fn read(fd: RawFd, buffer: *mut c_void, length: usize) -> isize {
    let Some(file) = find(fd) else {
        return fail(ERROR_INVALID_HANDLE);
    };
    finish(file.read(unsafe { slice::from_raw_parts_mut(buffer.cast(), length) }))
}

pub(crate) unsafe fn write(fd: RawFd, data: *const c_void, length: usize) -> isize {
    let Some(file) = find(fd) else {
        return fail(ERROR_INVALID_HANDLE);
    };
    finish(file.write(unsafe { slice::from_raw_parts(data.cast(), length) }))
}

pub(crate) unsafe fn writev(fd: RawFd, parts: *const iovec, count: c_int) -> isize {
    let parts = unsafe { slice::from_raw_parts(parts, count as usize) };
    let mut data = Vec::<u8>::new();
    for part in parts {
        data.extend_from_slice(unsafe {
            slice::from_raw_parts(part.iov_base.cast_const().cast(), part.iov_len)
        });
    }
    unsafe { write(fd, data.as_ptr().cast(), data.len()) }
}

/// Waits until a file is readable, which is all that it can wait for.
///
/// A negative descriptor is skipped, as POSIX has it: its `revents` is 0, and
/// it neither counts as ready nor ends the wait. Callers rely on that -- the
/// WireGuard and VPN stacks have no TUN device and wait on `-1` beside their
/// wake -- and reporting it as `POLLNVAL` stopped each of those stacks on its
/// first wait.
pub(crate) unsafe fn poll(fds: *mut pollfd, count: nfds_t, timeout: c_int) -> c_int {
    let fds = unsafe { slice::from_raw_parts_mut(fds, count as usize) };
    let timeout = u64::try_from(timeout).ok().map(Duration::from_millis);
    let deadline = timeout.map(|timeout| Instant::now() + timeout);
    let files: Vec<_> = fds.iter().map(|entry| find(entry.fd)).collect();
    let events: Vec<_> = files.iter().flatten().map(|file| file.event()).collect();
    loop {
        let mut ready = 0;
        for (entry, file) in fds.iter_mut().zip(&files) {
            entry.revents = match file {
                None if entry.fd < 0 => 0,
                None => POLLNVAL,
                Some(file) if file.is_readable() => POLLIN,
                Some(_) => 0,
            };
            ready += c_int::from(entry.revents != 0);
        }
        let left = deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
        if ready > 0 || left == Some(Duration::ZERO) {
            return ready;
        }
        // Rounded up, so as not to spin in the last millisecond.
        let wait = left.map_or(INFINITE, |left| {
            u32::try_from(left.as_nanos().div_ceil(1_000_000)).unwrap_or(INFINITE - 1)
        });
        let result =
            unsafe { WaitForMultipleObjects(events.len() as u32, events.as_ptr(), 0, wait) };
        if result == WAIT_FAILED {
            return -1;
        }
    }
}
