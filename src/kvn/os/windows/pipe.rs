//! A pair of connected streams, in memory.

use std::{
    collections::VecDeque,
    io::{self, Read, Write},
    sync::Arc,
};

use parking_lot::Mutex;
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_BROKEN_PIPE, HANDLE},
    System::Threading::{CreateEventW, SetEvent},
};

use super::{
    File,
    fd::{AsRawFd, OwnedFd, RawFd},
};

const CAPACITY: usize = 64 * 1024;

/// An event that resets itself when a thread stops waiting for it.
struct Event(HANDLE);

// SAFETY: Events are there to be used by several threads.
unsafe impl Send for Event {}
unsafe impl Sync for Event {}

impl Event {
    fn new() -> io::Result<Self> {
        let handle = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }

    fn set(&self) {
        unsafe { SetEvent(self.0) };
    }
}

impl Drop for Event {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

#[derive(Default)]
struct State {
    data: VecDeque<u8>,
    /// Either end is gone.
    closed: bool,
}

/// One direction.
struct Queue {
    state: Mutex<State>,
    event: Event,
}

impl Queue {
    fn new() -> io::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            state: Mutex::default(),
            event: Event::new()?,
        }))
    }

    fn close(&self) {
        self.state.lock().closed = true;
        self.event.set();
    }
}

struct End {
    incoming: Arc<Queue>,
    outgoing: Arc<Queue>,
}

impl File for End {
    fn is_readable(&self) -> bool {
        let state = self.incoming.state.lock();
        state.closed || !state.data.is_empty()
    }

    fn event(&self) -> HANDLE {
        self.incoming.event.0
    }

    fn read(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut state = self.incoming.state.lock();
        if state.data.is_empty() && !state.closed {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        state.data.read(buffer)
    }

    fn write(&self, data: &[u8]) -> io::Result<usize> {
        let mut state = self.outgoing.state.lock();
        if state.closed {
            return Err(io::Error::from_raw_os_error(ERROR_BROKEN_PIPE as i32));
        }
        let length = data.len().min(CAPACITY - state.data.len());
        if length == 0 && !data.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        state.data.extend(&data[..length]);
        drop(state);
        self.outgoing.event.set();
        Ok(length)
    }
}

/// The part of `UnixStream` that upstream uses. It never waits.
pub(crate) struct UnixStream {
    end: Arc<End>,
    fd: OwnedFd,
}

impl UnixStream {
    pub(crate) fn pair() -> io::Result<(Self, Self)> {
        let (first, second) = (Queue::new()?, Queue::new()?);
        let stream = |incoming: &Arc<Queue>, outgoing: &Arc<Queue>| {
            let end = Arc::new(End {
                incoming: incoming.clone(),
                outgoing: outgoing.clone(),
            });
            Self {
                fd: OwnedFd::new(end.clone()),
                end,
            }
        };
        Ok((stream(&first, &second), stream(&second, &first)))
    }

    pub(crate) fn set_nonblocking(&self, _: bool) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for UnixStream {
    fn drop(&mut self) {
        self.end.incoming.close();
        self.end.outgoing.close();
    }
}

impl AsRawFd for UnixStream {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl Read for UnixStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.end.read(buffer)
    }
}

impl Write for &UnixStream {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.end.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Write for UnixStream {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        (&*self).write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
