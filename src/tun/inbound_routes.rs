//! The routing a packet inbound gives its flows, which a reload can replace while it runs.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ipnetwork::IpNetwork;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::client_proxy_selector::ClientProxySelector;
use crate::resolver::Resolver;

type PeerKey = [u8; 32];

/// How one configuration routes the flows of an inbound.
pub(crate) struct InboundRoute {
    pub selector: Arc<ClientProxySelector>,
    pub resolver: Arc<dyn Resolver>,
    /// The peer behind each tunnel prefix. Without it, any source may have flows.
    peers: Option<Vec<(IpNetwork, PeerKey)>>,
    /// How long flows outlive the replacement of this route.
    grace: Duration,
    id: u64,
}

impl InboundRoute {
    pub fn new(
        selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
        peers: Option<Vec<(IpNetwork, PeerKey)>>,
    ) -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        Self {
            selector,
            resolver,
            peers,
            grace: Duration::from_secs(crate::resources::limits().reload_grace_secs),
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        }
    }

    fn peer(&self, source: IpAddr) -> Option<PeerKey> {
        self.peers
            .as_ref()?
            .iter()
            .find(|(prefix, _)| prefix.contains(source))
            .map(|(_, key)| *key)
    }
}

#[derive(Clone)]
pub(crate) struct InboundRoutes(watch::Receiver<Arc<InboundRoute>>);

impl InboundRoutes {
    /// Routing that is never replaced.
    pub fn fixed(selector: Arc<ClientProxySelector>, resolver: Arc<dyn Resolver>) -> Self {
        Self::replaceable(InboundRoute::new(selector, resolver, None)).1
    }

    pub fn replaceable(route: InboundRoute) -> (watch::Sender<Arc<InboundRoute>>, Self) {
        let (sender, receiver) = watch::channel(Arc::new(route));
        (sender, Self(receiver))
    }

    /// The route for a new flow from `source`, and how long that flow may run.
    pub fn admit(&self, source: IpAddr) -> (Arc<InboundRoute>, FlowLease) {
        let route = self.0.borrow().clone();
        let lease = FlowLease {
            routes: self.0.clone(),
            source,
            peer: route.peer(source),
            grace: route.grace,
            id: route.id,
        };
        (route, lease)
    }
}

/// Leaves out the route a flow began with, which could be of an older configuration.
pub(crate) struct FlowLease {
    routes: watch::Receiver<Arc<InboundRoute>>,
    source: IpAddr,
    peer: Option<PeerKey>,
    grace: Duration,
    id: u64,
}

impl FlowLease {
    /// Completes when the flow must end: at once if its source is no longer the same peer's,
    /// and when the reload grace runs out if its route was replaced.
    pub async fn ended(mut self) {
        let mut deadline = None;
        loop {
            {
                let route = self.routes.borrow_and_update();
                // A source whose peer is gone must not have its flows reach whoever is there now.
                if route.peers.is_some()
                    && (self.peer.is_none() || route.peer(self.source) != self.peer)
                {
                    return;
                }
                if route.id != self.id {
                    deadline.get_or_insert_with(|| Instant::now() + self.grace);
                }
            }
            let expired = async {
                match deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = expired => return,
                Ok(()) = self.routes.changed() => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;

    fn route(peers: Option<&[(&str, u8)]>, grace: u64) -> InboundRoute {
        let mut route = InboundRoute::new(
            Arc::new(ClientProxySelector::new(Vec::new())),
            Arc::new(crate::resolver::NativeResolver::new()),
            peers.map(|peers| {
                peers
                    .iter()
                    .map(|(prefix, key)| (prefix.parse().unwrap(), [*key; 32]))
                    .collect()
            }),
        );
        route.grace = Duration::from_secs(grace);
        route
    }

    #[tokio::test(start_paused = true)]
    async fn a_fixed_route_never_ends_a_flow() {
        let routes = InboundRoutes::fixed(
            Arc::new(ClientProxySelector::new(Vec::new())),
            Arc::new(crate::resolver::NativeResolver::new()),
        );
        let (_, lease) = routes.admit("10.0.0.2".parse().unwrap());
        let day = Duration::from_secs(86400);
        assert!(timeout(day, lease.ended()).await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn replaced_routes_drain_and_changed_peers_end_at_once() {
        let first = [("10.0.0.2/32", 1), ("10.0.0.3/32", 2), ("10.0.0.4/32", 3)];
        // The first peer stays, the second is gone and the third's address is the fourth's now.
        let second = [("10.0.0.2/32", 1), ("10.0.0.4/32", 4)];
        let (sender, routes) = InboundRoutes::replaceable(route(Some(&first), 300));
        let [kept, removed, reassigned] =
            ["10.0.0.2", "10.0.0.3", "10.0.0.4"].map(|ip| routes.admit(ip.parse().unwrap()).1);
        let mut kept = Box::pin(kept.ended());
        assert!(timeout(Duration::from_secs(1000), &mut kept).await.is_err());

        let started = Instant::now();
        sender.send_replace(Arc::new(route(Some(&second), 0)));
        removed.ended().await;
        reassigned.ended().await;
        assert_eq!(started.elapsed(), Duration::ZERO);

        // Another reload must not put the deadline off, whatever its own grace is.
        assert!(timeout(Duration::from_secs(200), &mut kept).await.is_err());
        sender.send_replace(Arc::new(route(Some(&second), 300)));
        kept.await;
        assert_eq!(started.elapsed(), Duration::from_secs(300));
    }

    #[tokio::test(start_paused = true)]
    async fn a_setup_that_outlasts_a_reload_still_drains() {
        let (sender, routes) = InboundRoutes::replaceable(route(None, 0));
        let (_, lease) = routes.admit("10.0.0.2".parse().unwrap());
        sender.send_replace(Arc::new(route(None, 300)));
        timeout(Duration::from_secs(1), lease.ended())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn sources_without_a_peer_have_no_flows() {
        let (_sender, routes) = InboundRoutes::replaceable(route(Some(&[("10.0.0.2/32", 1)]), 300));
        let (_, lease) = routes.admit("10.0.0.9".parse().unwrap());
        timeout(Duration::from_secs(1), lease.ended())
            .await
            .unwrap();
    }
}
