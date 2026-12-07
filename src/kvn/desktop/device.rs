//! The TUN device of a session.

use std::{
    io,
    net::Ipv4Addr,
    os::fd::{AsRawFd, RawFd},
};

use tun::AbstractDevice;

/// The name of the device on Linux and Windows. macOS chooses one.
pub const NAME: &str = "shoesd";
pub const ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
pub const NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

/// Removed when dropped, once the session has released it too.
pub(super) struct Device {
    name: String,
    device: tun::Device,
}

impl Device {
    pub(super) fn create(mtu: u16) -> io::Result<Self> {
        let mut config = tun::Configuration::default();
        config
            .address(ADDRESS)
            .netmask(NETMASK)
            .destination(GATEWAY)
            .mtu(mtu)
            .up();
        #[cfg(target_os = "linux")]
        config
            .tun_name(NAME)
            .platform_config(|config| _ = config.ensure_root_privileges(true));
        // The daemon adds the routes, so that it can remove them.
        #[cfg(target_os = "macos")]
        config.platform_config(|config| _ = config.enable_routing(false));
        let device = tun::create(&config).map_err(io::Error::other)?;
        close_on_exec(device.as_raw_fd())?;
        Ok(Self {
            name: device.tun_name().map_err(io::Error::other)?,
            device,
        })
    }

    pub(super) fn name(&self) -> &str {
        &self.name
    }

    /// The configuration, using this device.
    pub(super) fn configure(&self, config: &str) -> io::Result<String> {
        super::session::with_device_fd(config, self.device.as_raw_fd())
    }
}

/// The commands that the daemon runs must not keep the device.
fn close_on_exec(fd: RawFd) -> io::Result<()> {
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
