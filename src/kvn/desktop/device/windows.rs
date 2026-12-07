use std::{
    io,
    sync::{Arc, OnceLock},
    thread,
    time::{Duration, Instant},
};

use parking_lot::Mutex;
use windows_sys::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, HANDLE, NO_ERROR, WIN32_ERROR},
    NetworkManagement::{
        IpHelper::{
            GetIpInterfaceEntry, GetUnicastIpAddressEntry, MIB_IPINTERFACE_ROW,
            MIB_UNICASTIPADDRESS_ROW, SetIpInterfaceEntry,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{AF_INET, IpDadStatePreferred},
};
use wintun_bindings::{Adapter, Error, Packet, Session, UnsafeHandle, Wintun};

use super::{ADDRESS, NAME, NETMASK};
use crate::kvn::{
    os::{
        File,
        fd::{AsRawFd, OwnedFd},
    },
    session,
};

/// As much as WireGuard for Windows has.
const RING_CAPACITY: u32 = 8 * 1024 * 1024;

/// Longer than Windows takes to find out whether another host has an address.
const ADDRESS_TIMEOUT: Duration = Duration::from_secs(5);

/// Removed when dropped, once the session has released it too.
pub(in crate::kvn::desktop) struct Device(OwnedFd);

impl Device {
    pub(in crate::kvn::desktop) fn create(mtu: u16) -> io::Result<Self> {
        // The same each time, or Windows would take every session for another network.
        let hash = blake3::hash(b"shoes-wintun:shoesd");
        let id = u128::from_le_bytes(*hash.as_bytes().first_chunk().unwrap());
        let adapter = Adapter::create(&wintun()?, NAME, "shoes", Some(id))?;
        adapter.set_mtu(mtu.into())?;
        // wintun-bindings has another version of windows-sys. SAFETY: Both are 64 bits.
        let luid = NET_LUID_LH {
            Value: unsafe { adapter.get_luid().Value },
        };
        skip_duplicate_detection(luid)?;
        adapter.set_network_addresses_tuple(ADDRESS.into(), NETMASK.into(), None)?;
        let session = adapter.start_session(RING_CAPACITY)?;
        wait_for_address(luid);
        let tunnel = Tunnel {
            event: session.get_read_wait_event()?,
            received: Mutex::default(),
            session,
        };
        Ok(Self(OwnedFd::new(Arc::new(tunnel))))
    }

    pub(in crate::kvn::desktop) fn name(&self) -> &str {
        NAME
    }

    /// The configuration, using this device.
    pub(in crate::kvn::desktop) fn configure(&self, config: &str) -> io::Result<String> {
        session::with_device_fd(config, self.0.as_raw_fd())
    }
}

fn check(code: WIN32_ERROR) -> io::Result<()> {
    match code {
        NO_ERROR => Ok(()),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

/// Otherwise Windows would look for another host with our address for some seconds, and not use
/// it until then. There is no other host.
fn skip_duplicate_detection(luid: NET_LUID_LH) -> io::Result<()> {
    let mut row = MIB_IPINTERFACE_ROW {
        Family: AF_INET,
        InterfaceLuid: luid,
        ..Default::default()
    };
    check(unsafe { GetIpInterfaceEntry(&mut row) })?;
    row.DadTransmits = 0;
    // Has to be 0 for IPv4.
    row.SitePrefixLength = 0;
    check(unsafe { SetIpInterfaceEntry(&mut row) })
}

/// Until Windows uses our address, connections would go past the device.
fn wait_for_address(luid: NET_LUID_LH) {
    let mut row = MIB_UNICASTIPADDRESS_ROW {
        InterfaceLuid: luid,
        ..Default::default()
    };
    row.Address.Ipv4.sin_family = AF_INET;
    row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ADDRESS.octets());
    let deadline = Instant::now() + ADDRESS_TIMEOUT;
    loop {
        let result = check(unsafe { GetUnicastIpAddressEntry(&mut row) });
        if result.is_ok() && row.DadState == IpDadStatePreferred {
            return;
        }
        if Instant::now() > deadline {
            log::warn!(
                "TUN device: its address is not in use: {result:?}, {}",
                row.DadState
            );
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// `wintun.dll`, from beside the executable. Only its authors' one is loaded.
fn wintun() -> io::Result<Wintun> {
    static WINTUN: OnceLock<Wintun> = OnceLock::new();
    if let Some(wintun) = WINTUN.get() {
        return Ok(wintun.clone());
    }
    // SAFETY: It is WireGuard's, and only an administrator may write beside the daemon.
    let wintun = unsafe { wintun_bindings::load() }
        .map_err(|error| io::Error::other(format!("wintun.dll: {error}")))?;
    Ok(WINTUN.get_or_init(|| wintun).clone())
}

struct Tunnel {
    /// A packet that was received to find out whether there is one. Dropped before the session.
    received: Mutex<Option<Packet>>,
    event: UnsafeHandle<HANDLE>,
    session: Arc<Session>,
}

impl File for Tunnel {
    fn is_readable(&self) -> bool {
        let mut received = self.received.lock();
        if received.is_none() {
            match self.session.try_receive() {
                Ok(packet) => *received = packet,
                // The read will fail too.
                Err(_) => return true,
            }
        }
        received.is_some()
    }

    fn event(&self) -> HANDLE {
        self.event.0
    }

    fn read(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut received = self.received.lock();
        loop {
            let packet = match received.take() {
                Some(packet) => packet,
                None => self
                    .session
                    .try_receive()?
                    .ok_or(io::ErrorKind::WouldBlock)?,
            };
            // Someone may have raised the MTU since.
            let data = packet.bytes();
            if let Some(buffer) = buffer.get_mut(..data.len()) {
                buffer.copy_from_slice(data);
                return Ok(data.len());
            }
        }
    }

    fn write(&self, data: &[u8]) -> io::Result<usize> {
        let length = u16::try_from(data.len()).map_err(io::Error::other)?;
        match self.session.allocate_send_packet(length) {
            Ok(mut packet) => {
                packet.bytes_mut().copy_from_slice(data);
                self.session.send_packet(packet);
                Ok(data.len())
            }
            Err(Error::Io(error)) if error.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW as i32) => {
                Err(io::ErrorKind::WouldBlock.into())
            }
            Err(error) => Err(error.into()),
        }
    }
}
