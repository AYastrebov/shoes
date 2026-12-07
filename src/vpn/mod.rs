//! SSTP and OpenConnect client outbounds: layer-3 VPNs carried over TLS.
//!
//! Both are ordinary [`ProxyConnector`]s that need a carrier dialer, so they work at any hop of a
//! chain. The shared half is `tunnel.rs`: one login per configured server, whose packets run
//! through the same `ip_stack` as WireGuard. The protocols only set up a link and move packets.
//!
//! Everything lives in this directory. The rest of the crate reaches it through the functions
//! below and the two `Sstp` / `Openconnect` config variants.

pub(crate) mod config;
#[cfg(any(unix, windows))]
mod openconnect;
#[cfg(any(unix, windows))]
mod session;
#[cfg(any(unix, windows))]
mod sstp;
#[cfg(all(test, unix))]
mod testing;
#[cfg(any(unix, windows))]
mod tls;
#[cfg(any(unix, windows))]
mod tunnel;

use std::{io, sync::Arc};

use crate::{
    config::{ClientConfig, ClientProxyConfig, ResolvedClientConfig, Transport},
    resolver::Resolver,
    tcp::proxy_connector::ProxyConnector,
};

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

/// Checks a client's VPN settings; other protocols pass.
pub(crate) fn validate(config: &ClientConfig) -> io::Result<()> {
    let (label, tls) = match &config.protocol {
        ClientProxyConfig::Sstp(sstp) => {
            sstp.validate()?;
            ("SSTP", &sstp.tls)
        }
        ClientProxyConfig::Openconnect(openconnect) => {
            openconnect.validate()?;
            ("OpenConnect", &openconnect.tls)
        }
        _ => return Ok(()),
    };
    if cfg!(not(any(unix, windows))) {
        return Err(invalid(format!(
            "{label} is not available on this platform"
        )));
    }
    if config.transport != Transport::Tcp {
        return Err(invalid(format!("{label} requires transport: tcp")));
    }
    if config.address.is_unspecified() || config.address.address().hostname() == Some("") {
        return Err(invalid(format!("{label} requires a server address")));
    }
    #[cfg(any(unix, windows))]
    tls::Tls::new(label, &config.address, tls)?;
    #[cfg(not(any(unix, windows)))]
    let _ = tls;
    Ok(())
}

/// Rejects a VPN nested in another protocol, such as TLS: each brings its own TLS.
pub(crate) fn reject_inner(protocol: &ClientProxyConfig) -> io::Result<()> {
    match protocol {
        ClientProxyConfig::Sstp(_) | ClientProxyConfig::Openconnect(_) => Err(invalid(format!(
            "{} cannot be used as an inner proxy protocol; it does its own TLS, configured by its tls settings",
            protocol.protocol_name()
        ))),
        _ => Ok(()),
    }
}

/// The error for building a VPN as a handler over an existing stream.
pub(crate) fn not_a_stream_protocol() -> io::Error {
    invalid("SSTP and OpenConnect require a connector of their own")
}

/// Returns a connector if the client is a VPN.
#[cfg(any(unix, windows))]
pub(crate) fn connector(
    config: &ResolvedClientConfig,
    resolver: &Arc<dyn Resolver>,
) -> io::Result<Option<Box<dyn ProxyConnector>>> {
    Ok(tunnel::Connector::new(config, resolver.clone())?
        .map(|connector| Box::new(connector) as Box<dyn ProxyConnector>))
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn connector(
    _: &ResolvedClientConfig,
    _: &Arc<dyn Resolver>,
) -> io::Result<Option<Box<dyn ProxyConnector>>> {
    Ok(None)
}
