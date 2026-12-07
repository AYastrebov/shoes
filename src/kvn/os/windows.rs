//! File descriptors for Windows: numbers for anything that implements [`File`].

use std::{
    collections::HashMap,
    io,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicI32, Ordering},
    },
};

use parking_lot::RwLock;
use windows_sys::Win32::Foundation::HANDLE;

pub(crate) mod libc;
mod pipe;

pub(crate) mod unix {
    pub(crate) mod net {
        pub(crate) use super::super::pipe::UnixStream;
    }
}

/// What a file descriptor refers to. Neither reads nor writes wait.
pub(crate) trait File: Send + Sync {
    /// Whether a read would return something, be it an error.
    fn is_readable(&self) -> bool;

    /// An event that is set when the file becomes readable. It may also be set when it is not.
    fn event(&self) -> HANDLE;

    fn read(&self, buffer: &mut [u8]) -> io::Result<usize>;

    fn write(&self, data: &[u8]) -> io::Result<usize>;
}

static FILES: LazyLock<RwLock<HashMap<fd::RawFd, Arc<dyn File>>>> = LazyLock::new(Default::default);

fn find(fd: fd::RawFd) -> Option<Arc<dyn File>> {
    FILES.read().get(&fd).cloned()
}

/// The part of `std::os::fd` that upstream uses.
pub(crate) mod fd {
    use super::*;

    pub(crate) type RawFd = i32;

    pub(crate) trait AsRawFd {
        fn as_raw_fd(&self) -> RawFd;
    }

    pub(crate) trait FromRawFd {
        unsafe fn from_raw_fd(fd: RawFd) -> Self;
    }

    pub(crate) trait IntoRawFd {
        fn into_raw_fd(self) -> RawFd;
    }

    #[derive(Debug)]
    pub(crate) struct OwnedFd(RawFd);

    impl OwnedFd {
        pub(crate) fn new(file: Arc<dyn File>) -> Self {
            static NEXT: AtomicI32 = AtomicI32::new(1);
            let mut files = FILES.write();
            loop {
                let fd = NEXT.fetch_add(1, Ordering::Relaxed) & i32::MAX;
                if let std::collections::hash_map::Entry::Vacant(entry) = files.entry(fd) {
                    entry.insert(file);
                    return Self(fd);
                }
            }
        }

        pub(crate) fn try_clone(&self) -> io::Result<Self> {
            duplicate(self.0)
        }
    }

    impl Drop for OwnedFd {
        fn drop(&mut self) {
            // The file may have descriptors of its own, so it must not be dropped under the lock.
            let file = FILES.write().remove(&self.0);
            drop(file);
        }
    }

    impl AsRawFd for OwnedFd {
        fn as_raw_fd(&self) -> RawFd {
            self.0
        }
    }

    impl FromRawFd for OwnedFd {
        unsafe fn from_raw_fd(fd: RawFd) -> Self {
            Self(fd)
        }
    }

    impl IntoRawFd for OwnedFd {
        fn into_raw_fd(self) -> RawFd {
            std::mem::ManuallyDrop::new(self).0
        }
    }

    /// Upstream creates a device itself only on Unix. On Windows, a descriptor that is not one
    /// lets this fail when it is used.
    impl IntoRawFd for tun::Device {
        fn into_raw_fd(self) -> RawFd {
            -1
        }
    }

    pub(crate) struct BorrowedFd(RawFd);

    impl BorrowedFd {
        pub(crate) unsafe fn borrow_raw(fd: RawFd) -> Self {
            Self(fd)
        }

        pub(crate) fn try_clone_to_owned(&self) -> io::Result<OwnedFd> {
            duplicate(self.0)
        }
    }

    fn duplicate(fd: RawFd) -> io::Result<OwnedFd> {
        let file = find(fd).ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))?;
        Ok(OwnedFd::new(file))
    }
}
