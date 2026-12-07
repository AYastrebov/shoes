//! Microsoft's Secure Socket Tunneling Protocol: PPP over HTTPS.

mod crypto;
mod handshake;
mod packet;
mod ppp;
mod session;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;

pub(super) use handshake::Sstp;
