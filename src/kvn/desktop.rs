//! What `shoesd`, the desktop daemon in `kvn/shoesd`, needs of shoes.
//!
//! The daemon runs as root for an app that does not, so a configuration from the app may do nothing
//! but carry the traffic of this device: see [`validate`].

use std::{fmt, io, path::Path, sync::Arc};

use super::{hooks, rotating_file::RotatingFile, session};
use crate::{
    config::{Config, ResolvedConfig},
    logging::FileLogWriter,
    tun::NoOpSocketProtector,
};
use device::Device;

mod device;

pub use device::{ADDRESS, NAME, NETMASK};

#[derive(Debug)]
pub enum StartError {
    /// The configuration is wrong, or asks for what the daemon does not do.
    Config(io::Error),
    /// The session did not start.
    Session(String),
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(error) => error.fmt(f),
            Self::Session(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for StartError {}

/// A session with a TUN device of its own. There is one at most.
pub struct Session {
    id: u32,
    device: Device,
}

impl Session {
    /// Starts a session and waits until it is up. Whatever the configuration says about the TUN
    /// device, except for its MTU, is replaced. `ended` is called with the reason if the session
    /// ends by itself, on a thread of its own.
    ///
    /// This and [`stop`](Self::stop) block, and must not be called on a thread of an async runtime.
    pub fn start(
        config: &str,
        ended: impl FnOnce(&str) + Send + 'static,
    ) -> Result<Self, StartError> {
        let mtu = validate(config).map_err(StartError::Config)?;
        let device = Device::create(mtu)
            .map_err(|error| StartError::Session(format!("no TUN device: {error}")))?;
        let config = device.configure(config).map_err(StartError::Config)?;
        let host = session::Host {
            protector: Arc::new(NoOpSocketProtector),
            traffic: None,
            stopped: Some(Box::new(move |_, reason| ended(reason))),
        };
        match session::start(&config, None, host) {
            Ok(id) => Ok(Self { id, device }),
            Err(()) => Err(StartError::Session(
                session::last_error().unwrap_or_default(),
            )),
        }
    }

    /// The name of the TUN device.
    pub fn interface(&self) -> &str {
        self.device.name()
    }

    /// Ends the session, if it has not ended by itself. Returns whether the TUN device is gone.
    pub fn stop(self) -> bool {
        session::stop(self.id.into())
    }
}

/// Checks a configuration without starting anything, and returns its MTU.
///
/// It may have no listener, and nothing that writes to files.
pub fn validate(config: &str) -> io::Result<u16> {
    let configs = crate::config::load_config_str(config)?;
    for config in &configs {
        let entry = match config {
            Config::TunServer(_)
            | Config::ClientConfigGroup(_)
            | Config::RuleConfigGroup(_)
            | Config::RuleSourceGroup(_)
            | Config::DnsConfigGroup(_)
            | Config::NamedPem(_) => continue,
            Config::GlobalSettings(settings) if settings.rule_cache_dir.is_none() => continue,
            Config::GlobalSettings(_) => "rule_cache_dir".to_owned(),
            Config::Server(server) => format!("a listener on {}", server.bind_location),
            Config::ClashApi(_) => "the Clash API".to_owned(),
            Config::CacheFile(_) => "cache_file_path".to_owned(),
            Config::CertificateSource(_) => "a certificate source".to_owned(),
        };
        return Err(refused(&entry));
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let validated = runtime.block_on(crate::config::compile_configs(configs))?;
    validated.validate_ffi_support()?;
    if validated.dns_groups.iter().any(|group| {
        let fake_ip = group.fake_ip.as_ref();
        fake_ip.is_some_and(|options| options.state_file.is_some())
    }) {
        return Err(refused("a fake DNS state_file"));
    }
    let mut tuns = validated.configs.iter().filter_map(|config| match config {
        ResolvedConfig::TunServer(tun) => Some(tun.mtu),
        _ => None,
    });
    match (tuns.next(), tuns.next()) {
        (Some(mtu), None) => Ok(mtu),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the configuration must have one TUN section",
        )),
    }
}

fn refused(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("the daemon runs only the tunnel, but the configuration has {what}"),
    )
}

/// Bytes sent and received in this session, or the last one.
pub fn traffic() -> (u64, u64) {
    hooks::traffic()
}

/// Reconnects what does not notice by itself that the device is on another network.
pub fn network_changed() {
    hooks::network_changed();
}

/// Writes the log to a file, which is rotated.
pub fn log_file(path: &Path) -> io::Result<FileLogWriter> {
    FileLogWriter::from_file(RotatingFile::open(path)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_a_tunnel() {
        assert_eq!(validate("- device_fd: 0\n  mtu: 1400\n").unwrap(), 1400);
        let with_groups = "
- global_settings: {max_streams: 100}
- client_group: proxy
  client_proxies: {address: '192.0.2.1:1080', protocol: {type: socks}}
- dns_group: dns
  dns_servers: [{url: 'https://1.1.1.1/dns-query', server_name: one.one.one.one}]
- device_fd: 0
  dns: {servers: dns}
  rules: [{masks: 0.0.0.0/0, action: allow, client_chain: proxy}]
";
        validate(with_groups).unwrap();
    }

    #[test]
    fn refuses_what_is_not_a_tunnel() {
        for (entry, named) in [
            (
                "address: 127.0.0.1:1080\n  protocol: {type: socks}",
                "a listener on 127.0.0.1:1080",
            ),
            (
                "global_settings: {rule_cache_dir: /tmp/rules}",
                "has rule_cache_dir",
            ),
            ("cache_file_path: /tmp/cache", "has cache_file_path"),
            (
                "clash_api_address: 127.0.0.1:9090\n  secret: secret",
                "the Clash API",
            ),
        ] {
            let error = validate(&format!("- device_fd: 0\n- {entry}\n")).unwrap_err();
            assert_eq!(
                error.kind(),
                io::ErrorKind::InvalidInput,
                "{entry}: {error}"
            );
            assert!(error.to_string().contains(named), "{entry}: {error}");
        }
    }

    #[test]
    fn refuses_other_than_one_tunnel() {
        validate("[]").unwrap_err();
        validate("- device_fd: 0\n- device_fd: 0\n").unwrap_err();
        validate("this: is: not: a: config").unwrap_err();
        validate("- device_name: shoesd\n  auto_route: true\n").unwrap_err();
    }
}
