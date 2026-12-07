//! The TLS session under a VPN.
//!
//! tokio-rustls rather than the crate's own stream: SSTP needs the peer's certificate, and
//! OpenConnect needs each write to be one TLS record.

use std::{io, net::IpAddr, sync::Arc};

use rustls::pki_types::ServerName;

use super::{config::VpnTlsConfig, invalid};
use crate::{address::NetLocation, async_stream::AsyncStream, tcp::carrier_dialer::CarrierDialer};

pub(super) type TlsStream = tokio_rustls::client::TlsStream<Box<dyn AsyncStream>>;

pub(super) struct Tls {
    label: &'static str,
    connector: tokio_rustls::TlsConnector,
    server_name: ServerName<'static>,
    /// The HTTP `Host`: the name the certificate is checked against, with the port unless 443.
    pub host: String,
}

impl Tls {
    pub fn new(
        label: &'static str,
        address: &NetLocation,
        config: &VpnTlsConfig,
    ) -> io::Result<Self> {
        let host = address.address().to_string();
        let sni = if config.sni_hostname.is_unspecified() {
            Some(host.clone())
        } else {
            // As for the `tls` client, an empty name sends none.
            config
                .sni_hostname
                .clone()
                .into_option()
                .filter(|name| !name.is_empty())
        };
        let client = crate::rustls_config_util::try_create_client_config(
            config.verify,
            config.server_fingerprints.clone().into_vec(),
            vec![],
            sni.is_some(),
            None,
            false,
            &Default::default(),
        )?;
        let server_name = ServerName::try_from(sni.unwrap_or(host))
            .map_err(|error| invalid(format!("{label}: invalid server name: {error}")))?;
        let mut host = server_name.to_str().into_owned();
        if matches!(&server_name, ServerName::IpAddress(ip) if IpAddr::from(*ip).is_ipv6()) {
            host = format!("[{host}]");
        }
        if address.port() != 443 {
            host = format!("{host}:{}", address.port());
        }
        Ok(Self {
            label,
            connector: Arc::new(client).into(),
            server_name,
            host,
        })
    }

    pub async fn connect(&self, dialer: &dyn CarrierDialer) -> io::Result<TlsStream> {
        let context = |error: io::Error| {
            io::Error::new(
                error.kind(),
                format!("{}: connecting to {}: {error}", self.label, self.host),
            )
        };
        let carrier = dialer.open_stream().await.map_err(context)?;
        self.connector
            .connect_with(self.server_name.clone(), carrier, |session| {
                // At its limit rustls takes part of a write, which would split an OpenConnect
                // frame over two records. The sessions flush often enough to bound the buffer.
                session.set_buffer_limit(None);
            })
            .await
            .map_err(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::option_util::NoneOrOne;

    /// RFC 7230 section 5.4, following `sni_hostname` so a server that routes on `Host` finds
    /// its site when the client dials a literal.
    #[test]
    fn the_host_header_names_the_verified_server() {
        for (address, sni, host) in [
            ("vpn.example.com:443", None, "vpn.example.com"),
            ("vpn.example.com:8443", None, "vpn.example.com:8443"),
            ("192.0.2.1:443", None, "192.0.2.1"),
            ("[2001:db8::1]:443", None, "[2001:db8::1]"),
            ("[2001:db8::1]:8443", None, "[2001:db8::1]:8443"),
            ("192.0.2.1:443", Some("vpn.example.com"), "vpn.example.com"),
            ("vpn.example.com:443", Some("2001:db8::1"), "[2001:db8::1]"),
            ("192.0.2.1:443", Some(""), "192.0.2.1"),
        ] {
            let config = VpnTlsConfig {
                sni_hostname: sni.map_or(NoneOrOne::Unspecified, |s| NoneOrOne::One(s.into())),
                ..Default::default()
            };
            let location = NetLocation::from_str(address, None).unwrap();
            let tls = Tls::new("VPN", &location, &config).unwrap();
            assert_eq!(tls.host, host, "{address} with {sni:?}");
        }
    }
}
