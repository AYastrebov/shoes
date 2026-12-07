use std::{
    io,
    net::Ipv4Addr,
    os::fd::{AsRawFd, RawFd},
};

use tun::AbstractDevice;

#[cfg(target_os = "linux")]
use super::NAME;
use super::{ADDRESS, NETMASK};
use crate::kvn::session;

const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

/// Removed when dropped, once the session has released it too.
pub(in crate::kvn::desktop) struct Device {
    name: String,
    device: tun::Device,
}

impl Device {
    pub(in crate::kvn::desktop) fn create(mtu: u16) -> io::Result<Self> {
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

    pub(in crate::kvn::desktop) fn name(&self) -> &str {
        &self.name
    }

    /// The configuration, using this device.
    pub(in crate::kvn::desktop) fn configure(&self, config: &str) -> io::Result<String> {
        session::with_device_fd(config, self.device.as_raw_fd())
    }
}

/// The commands that the daemon runs must not keep the device.
fn close_on_exec(fd: RawFd) -> io::Result<()> {
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
