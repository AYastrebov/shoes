//! Cisco AnyConnect's protocol as ocserv and the openconnect client speak it: CSTP over TLS.

mod auth;
mod cstp;
mod handshake;
mod http;
mod session;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;
mod xml;

pub(super) use handshake::OpenConnect;
