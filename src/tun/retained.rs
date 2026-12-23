use std::io;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::fd::OwnedFd;
#[cfg(target_os = "linux")]
use std::os::unix::fs::OpenOptionsExt;

pub(crate) struct RetainedDevice {
    fd: OwnedFd,
    pub(super) offload: bool,
}

impl RetainedDevice {
    /// Creates a device that must not exist yet.
    #[cfg(target_os = "linux")]
    pub(crate) fn create(name: &str, requested_offload: Option<bool>) -> io::Result<Self> {
        Self::open(name, requested_offload, true)
    }

    /// Opens a device the host configures, attaching to it when the host created it first.
    #[cfg(target_os = "linux")]
    pub(crate) fn attach(name: &str, requested_offload: Option<bool>) -> io::Result<Self> {
        Self::open(name, requested_offload, false)
    }

    #[cfg(target_os = "linux")]
    fn open(name: &str, requested_offload: Option<bool>, exclusive: bool) -> io::Result<Self> {
        if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.as_bytes().contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TUN device name",
            ));
        }
        let create = |offload: bool| -> io::Result<Self> {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open("/dev/net/tun")?;
            let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
            for (target, source) in request.ifr_name.iter_mut().zip(name.bytes()) {
                *target = source as libc::c_char;
            }
            // EXCL prevents accidentally attaching to a device created after preflight.
            request.ifr_ifru.ifru_flags = (libc::IFF_TUN
                | libc::IFF_NO_PI
                | if exclusive { libc::IFF_TUN_EXCL } else { 0 }
                | if offload { libc::IFF_VNET_HDR } else { 0 })
                as libc::c_short;
            if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request) } < 0 {
                return Err(io::Error::last_os_error());
            }
            if offload {
                super::offload::configure(file.as_raw_fd())?;
            }
            Ok(Self {
                fd: file.into(),
                offload,
            })
        };
        match create(requested_offload.unwrap_or(true)) {
            Err(error) if requested_offload.is_none() => {
                log::warn!("TUN {name} offload unavailable: {error}; trying ordinary packets");
                create(false)
            }
            result => result,
        }
    }

    /// Creates a device that shoes configures itself: address, MTU and link up.
    #[cfg(target_os = "linux")]
    pub(crate) fn configured(config: &crate::config::TunConfig) -> io::Result<Self> {
        let mut server = super::TunServerConfig::new()
            .mtu(config.mtu)
            .tcp_enabled(config.tcp_enabled);
        server.tun_name = config.device_name.clone();
        server.address = config.address;
        server.netmask = config.netmask;
        server.destination = config.destination;
        server.segmentation_offload = config.segmentation_offload;
        if let Some(packet_information) = config.packet_information {
            server.packet_information = packet_information;
        }
        let (fd, offload) = super::create_device(&server, server.offload_enabled()?)?;
        Ok(Self { fd, offload })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn raw_fd(&self) -> std::os::fd::RawFd {
        self.fd.as_raw_fd()
    }

    pub(super) fn duplicate(&self) -> io::Result<OwnedFd> {
        self.fd.try_clone()
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn index(name: &str) -> u32 {
        let name = std::ffi::CString::new(name).unwrap();
        unsafe { libc::if_nametoindex(name.as_ptr()) }
    }

    fn persist(device: &RetainedDevice, enabled: bool) {
        let enabled = libc::c_ulong::from(enabled);
        assert_eq!(
            unsafe { libc::ioctl(device.fd.as_raw_fd(), libc::TUNSETPERSIST, enabled) },
            0
        );
    }

    #[test]
    #[ignore = "requires CAP_NET_ADMIN and /dev/net/tun"]
    fn attach_adopts_a_device_the_host_created_and_create_refuses_it() {
        let name = format!("shr{:08x}", rand::random::<u32>());
        // A persistent device outlives its creator, as one made by `ip tuntap add` does.
        let host = RetainedDevice::attach(&name, Some(false)).unwrap();
        persist(&host, true);
        let created = index(&name);
        drop(host);
        assert_eq!(index(&name), created);

        assert!(RetainedDevice::create(&name, Some(false)).is_err());
        for offload in [Some(false), Some(true), None] {
            let device = RetainedDevice::attach(&name, offload).unwrap();
            assert_eq!(index(&name), created);
            assert_eq!(device.offload, offload != Some(false));
            // One reader at a time: a second process cannot take the packets.
            assert!(RetainedDevice::attach(&name, offload).is_err());
            // Each stack reads through a duplicate, which keeps the device attached.
            let stack = device.duplicate().unwrap();
            drop(device);
            assert!(RetainedDevice::attach(&name, offload).is_err());
            drop(stack);
        }

        let device = RetainedDevice::attach(&name, Some(false)).unwrap();
        persist(&device, false);
        drop(device);
        assert_eq!(index(&name), 0);
    }
}
