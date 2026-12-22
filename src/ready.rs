//! `--ready-fd`: tells a parent process that startup finished.

use std::io::{self, Write};

/// The write end of the parent's pipe. Closing it without [`Self::signal`]
/// reports a failed start.
pub(crate) struct ReadyPipe(std::fs::File);

impl ReadyPipe {
    /// Takes ownership of an inherited descriptor and keeps it from child
    /// processes. Call it before anything opens a file, which could reuse the
    /// number of a descriptor that was not passed at all.
    #[cfg(unix)]
    pub(crate) fn claim(value: &str) -> io::Result<Self> {
        use std::os::fd::FromRawFd;

        let refused = |reason| io::Error::new(io::ErrorKind::InvalidInput, reason);
        let fd = value
            .parse::<i32>()
            .ok()
            .filter(|fd| *fd > libc::STDERR_FILENO)
            .ok_or_else(|| refused("needs a descriptor number of 3 or higher"))?;
        // SAFETY: fcntl only inspects and flags the descriptor table entry.
        let status = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if status < 0 {
            return Err(refused("names a descriptor that is not open"));
        }
        if status & libc::O_ACCMODE == libc::O_RDONLY {
            return Err(refused("names a descriptor that is not writable"));
        }
        // SAFETY: as above.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the descriptor is open, and the parent passed it to be owned here.
        Ok(Self(unsafe { std::fs::File::from_raw_fd(fd) }))
    }

    #[cfg(not(unix))]
    pub(crate) fn claim(_value: &str) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "is supported only on Unix",
        ))
    }

    /// Writes the byte `1` and closes the pipe.
    pub(crate) fn signal(mut self) {
        if let Err(error) = self.0.write_all(b"1") {
            log::warn!("--ready-fd: could not report readiness: {error}");
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};

    use super::*;

    #[test]
    fn a_claimed_pipe_is_kept_from_children_and_closed_by_the_signal() {
        let mut ends = [0; 2];
        // SAFETY: pipe fills two descriptors that nothing else owns yet.
        assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
        // SAFETY: each descriptor is taken over exactly once.
        let (mut reader, writer) = unsafe {
            (
                std::fs::File::from_raw_fd(ends[0]),
                OwnedFd::from_raw_fd(ends[1]),
            )
        };
        assert!(ReadyPipe::claim(&reader.as_raw_fd().to_string()).is_err());
        let fd = writer.into_raw_fd();
        // SAFETY: the descriptor is open.
        let flags = || unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert_eq!(flags() & libc::FD_CLOEXEC, 0);
        let pipe = ReadyPipe::claim(&fd.to_string()).unwrap();
        assert_ne!(flags() & libc::FD_CLOEXEC, 0);
        pipe.signal();
        let mut received = Vec::new();
        reader.read_to_end(&mut received).unwrap();
        assert_eq!(received, b"1");
    }

    #[test]
    fn values_that_are_not_an_open_descriptor_are_refused() {
        for value in ["", "x", "-1", "0", "2", "1000000"] {
            assert!(ReadyPipe::claim(value).is_err(), "{value}");
        }
    }
}
