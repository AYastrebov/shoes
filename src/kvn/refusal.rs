//! What the TUN server refuses when an app tries to connect.
//!
//! This is a child of `client_proxy_selector`, whose rules it reads.

use std::net::SocketAddr;

use super::{ClientProxySelector, ConnectAction};
use crate::rules::{Outcome, Traffic};

impl ClientProxySelector {
    /// Whether the rules block every TCP connection to `address`.
    ///
    /// Upstream accepts a connection before it asks the rules, so the app sees a blocked one open
    /// and then close. An app tries the next address of a site when it cannot connect, but not
    /// when it could. With IPv6 blocked, that would break every site that has it.
    ///
    /// Where more than the address decides, the answer is no, and the connection is judged as
    /// upstream does it.
    pub(crate) fn refuses(&self, address: SocketAddr) -> bool {
        let ip = address.ip().to_canonical();
        let answered_here = address.port() == 53 && self.dns_interception.is_some();
        let stands_for_name = self
            .fake_dns
            .as_ref()
            .is_some_and(|context| context.contains(ip));
        let named_later = self.sniff_enabled && self.has_hostname_rules;
        if answered_here || stands_for_name || named_later {
            return false;
        }
        for rule in &self.rules {
            let outcome = rule.predicate.evaluate_with_traffic(
                None,
                Some(ip),
                address.port(),
                Some(Traffic::TCP),
            );
            match outcome {
                Outcome::Match => return matches!(rule.action, ConnectAction::Block),
                Outcome::Miss => {}
                Outcome::Unknown { .. } => return false,
            }
        }
        // What no rule matches is blocked.
        true
    }
}
