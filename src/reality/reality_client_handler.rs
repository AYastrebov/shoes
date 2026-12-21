//! REALITY client setup using the shared rustls transport.

use async_trait::async_trait;

use super::{CipherSuite, Mldsa65VerifyKey, RealityClientConfig};
use crate::address::ResolvedLocation;
use crate::async_stream::{AsyncMessageStream, AsyncStream};
use crate::client_hello::ClientHello;
use crate::crypto::{CryptoTlsStream, TlsReadMode};
use crate::tcp::tcp_handler::{ClientTransport, TcpClientHandler, TcpClientSetupResult};

#[derive(Debug)]
pub struct RealityClientHandler {
    mldsa65_verify: Option<Mldsa65VerifyKey>,
    public_key: [u8; 32],
    short_id: [u8; 8],
    server_name: rustls::pki_types::ServerName<'static>,
    cipher_suites: Vec<CipherSuite>,
    client_hello: ClientHello,
    handler: RealityInnerClientHandler,
}

#[derive(Debug)]
pub enum RealityInnerClientHandler {
    Default(Box<dyn TcpClientHandler>),
    VisionVless { uuid: Box<[u8]>, udp_enabled: bool },
}

impl RealityClientHandler {
    pub fn new(
        public_key: [u8; 32],
        short_id: [u8; 8],
        server_name: rustls::pki_types::ServerName<'static>,
        cipher_suites: Vec<CipherSuite>,
        handler: Box<dyn TcpClientHandler>,
    ) -> Self {
        Self {
            mldsa65_verify: None,
            public_key,
            short_id,
            server_name,
            cipher_suites,
            client_hello: ClientHello::Rustls,
            handler: RealityInnerClientHandler::Default(handler),
        }
    }
    pub fn new_vision_vless(
        public_key: [u8; 32],
        short_id: [u8; 8],
        server_name: rustls::pki_types::ServerName<'static>,
        cipher_suites: Vec<CipherSuite>,
        user_id: Box<[u8]>,
        udp_enabled: bool,
    ) -> Self {
        Self {
            mldsa65_verify: None,
            public_key,
            short_id,
            server_name,
            cipher_suites,
            client_hello: ClientHello::Rustls,
            handler: RealityInnerClientHandler::VisionVless {
                uuid: user_id,
                udp_enabled,
            },
        }
    }

    pub fn with_mldsa65_verify(mut self, key: Option<Mldsa65VerifyKey>) -> Self {
        self.mldsa65_verify = key;
        self
    }

    pub fn with_client_hello(mut self, client_hello: ClientHello) -> Self {
        self.client_hello = client_hello;
        self
    }

    async fn setup_client_stream_common(
        &self,
        client_stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<CryptoTlsStream<Box<dyn AsyncStream>>> {
        match &self.server_name {
            rustls::pki_types::ServerName::DnsName(_) => {}
            rustls::pki_types::ServerName::IpAddress(ip) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("REALITY requires DNS name, got IP address: {:?}", ip),
                ));
            }
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "REALITY requires DNS name",
                ));
            }
        };

        log::debug!("REALITY CLIENT: Creating authenticated TLS connection");
        let reality_config = RealityClientConfig {
            mldsa65_verify: self.mldsa65_verify.clone(),
            public_key: self.public_key,
            short_id: self.short_id,
            server_name: self.server_name.clone(),
            cipher_suites: self.cipher_suites.clone(),
            client_hello: self.client_hello,
        };

        let connection = reality_config.create_connection()?;
        let mode = match self.handler {
            RealityInnerClientHandler::VisionVless { .. } => TlsReadMode::PreserveRecords,
            RealityInnerClientHandler::Default(_) => TlsReadMode::Stream,
        };
        let stream = CryptoTlsStream::handshake(client_stream, connection, mode, &[])
            .await
            .map_err(|error| explain_retry(error, self.client_hello))?;
        log::debug!(
            "REALITY CLIENT: Handshake completed successfully, negotiated_group={:?}",
            stream.negotiated_group()
        );

        Ok(stream)
    }
}

/// rustls reports `Unsupported` when the server answers with a HelloRetryRequest.
/// REALITY authenticates a single hello, so there is nothing to retry.
fn explain_retry(error: std::io::Error, client_hello: ClientHello) -> std::io::Error {
    if error.kind() != std::io::ErrorKind::Unsupported {
        return error;
    }
    let hint = match client_hello {
        ClientHello::Rustls => "",
        _ => " or set client_hello: rustls",
    };
    std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!(
            "REALITY server asked for a key exchange group without a key share; \
             use a cover site that accepts X25519{hint}: {error}"
        ),
    )
}

#[async_trait]
impl TcpClientHandler for RealityClientHandler {
    fn has_session_pool(&self) -> bool {
        matches!(&self.handler, RealityInnerClientHandler::Default(handler) if handler.has_session_pool())
    }

    async fn connect_client_tcp(
        &self,
        transport: ClientTransport<'_>,
        target: ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        if let RealityInnerClientHandler::Default(handler) = &self.handler {
            let transport = transport.wrap(|stream| self.setup_client_stream_common(stream));
            handler.connect_client_tcp(transport, target).await
        } else {
            self.setup_client_tcp_stream(transport.open.await?, target)
                .await
        }
    }

    async fn connect_client_udp(
        &self,
        transport: ClientTransport<'_>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        if let RealityInnerClientHandler::Default(handler) = &self.handler {
            let transport = transport.wrap(|stream| self.setup_client_stream_common(stream));
            handler.connect_client_udp(transport, target).await
        } else {
            self.setup_client_udp_bidirectional(transport.open.await?, target)
                .await
        }
    }

    async fn prepare_target(
        &self,
        target: ResolvedLocation,
        resolver: &std::sync::Arc<dyn crate::resolver::Resolver>,
    ) -> std::io::Result<ResolvedLocation> {
        match &self.handler {
            RealityInnerClientHandler::Default(handler) => {
                handler.prepare_target(target, resolver).await
            }
            RealityInnerClientHandler::VisionVless { .. } => Ok(target),
        }
    }

    async fn try_reuse_tcp_stream(
        &self,
        target: &ResolvedLocation,
    ) -> std::io::Result<Option<TcpClientSetupResult>> {
        match &self.handler {
            RealityInnerClientHandler::Default(handler) => {
                handler.try_reuse_tcp_stream(target).await
            }
            RealityInnerClientHandler::VisionVless { .. } => Ok(None),
        }
    }

    async fn setup_client_tcp_stream(
        &self,
        client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        let tls_stream = self.setup_client_stream_common(client_stream).await?;

        match self.handler {
            RealityInnerClientHandler::Default(ref handler) => {
                handler
                    .setup_client_tcp_stream(Box::new(tls_stream), remote_location)
                    .await
            }
            RealityInnerClientHandler::VisionVless { ref uuid, .. } => {
                crate::vless::vless_client_handler::setup_custom_tls_vision_vless_client_stream(
                    tls_stream,
                    uuid,
                    remote_location.location(),
                )
                .await
            }
        }
    }

    fn supports_udp_over_tcp(&self) -> bool {
        match &self.handler {
            RealityInnerClientHandler::Default(handler) => handler.supports_udp_over_tcp(),
            RealityInnerClientHandler::VisionVless { udp_enabled, .. } => *udp_enabled,
        }
    }

    async fn setup_client_udp_bidirectional(
        &self,
        client_stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn crate::async_stream::AsyncMessageStream>> {
        let tls_stream = self.setup_client_stream_common(client_stream).await?;

        match &self.handler {
            RealityInnerClientHandler::Default(handler) => {
                handler
                    .setup_client_udp_bidirectional(Box::new(tls_stream), target)
                    .await
            }
            RealityInnerClientHandler::VisionVless { uuid, .. } => {
                crate::vless::vless_client_handler::setup_vision_vless_udp_bidirectional(
                    tls_stream,
                    uuid,
                    target.into_location(),
                    crate::vless::VisionWriteErrorPolicy::Legacy,
                )
                .await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Answers one hello as a cover site that only accepts P-384, over `version`.
    async fn cover_answer(
        peer: &mut tokio::io::DuplexStream,
        version: &'static rustls::SupportedProtocolVersion,
    ) {
        let cert = rcgen::generate_simple_self_signed(vec!["cover.test".into()]).unwrap();
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP384R1];
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())
                    .into(),
            )
            .unwrap();
        let mut server = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        while !server.wants_write() {
            let mut bytes = [0; 4096];
            let n = peer.read(&mut bytes).await.unwrap();
            server.read_tls(&mut &bytes[..n]).unwrap();
            server.process_new_packets().unwrap();
        }
        let mut answer = Vec::new();
        server.write_tls(&mut answer).unwrap();
        peer.write_all(&answer).await.unwrap();
    }

    async fn error_from(version: &'static rustls::SupportedProtocolVersion) -> std::io::Error {
        let mut public_key = [0; 32];
        public_key[0] = 9;
        let handler = RealityClientHandler::new(
            public_key,
            [0; 8],
            "cover.test".try_into().unwrap(),
            Vec::new(),
            Box::new(crate::port_forward_handler::PortForwardClientHandler),
        )
        .with_client_hello(ClientHello::Chrome);
        let (stream, mut peer) = tokio::io::duplex(65536);
        let (result, ()) = tokio::join!(
            handler.setup_client_stream_common(Box::new(stream)),
            cover_answer(&mut peer, version)
        );
        result.err().unwrap()
    }

    #[tokio::test]
    async fn a_tls12_cover_site_is_reported_as_such() {
        let error = error_from(&rustls::version::TLS12).await.to_string();
        assert!(error.contains("TLS 1.3"), "{error}");
        assert!(!error.contains("X25519"), "{error}");
    }

    #[tokio::test]
    async fn hello_retry_error_names_the_remedies() {
        let error = error_from(&rustls::version::TLS13).await;
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
        for text in ["cover site", "client_hello: rustls"] {
            assert!(error.to_string().contains(text), "{error}");
        }
    }

    #[test]
    fn only_retry_errors_are_explained() {
        let explain = |kind: std::io::ErrorKind, hello| explain_retry(kind.into(), hello);
        let rustls = explain(std::io::ErrorKind::Unsupported, ClientHello::Rustls).to_string();
        assert!(rustls.contains("cover site") && !rustls.contains("client_hello"));
        let other = explain(std::io::ErrorKind::PermissionDenied, ClientHello::Chrome);
        assert!(!other.to_string().contains("cover site"));
    }
}
