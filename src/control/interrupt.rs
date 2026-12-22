//! Closing connections on fallback members that failed their check.
//!
//! A connection takes one cancellation token and holds it in every such group on
//! its route, at the moment the group chooses the member. Cancelling the token
//! closes the connection the same way the controller does.

use std::collections::HashMap;
use std::sync::Arc;

use parking_lot::Mutex;
use tokio_util::sync::CancellationToken;

/// The token of one connection and the groups that may cancel it.
#[derive(Debug, Default)]
pub struct Interrupt {
    pub token: CancellationToken,
    pub(crate) holds: Vec<Hold>,
}

/// What one group holds, shared by its instances in successive generations so that
/// a reload keeps watching older connections.
#[derive(Debug, Default)]
pub(crate) struct Routes {
    next: u64,
    /// The published group instance. Only its checks move routes: a session that
    /// outlives a reload still asks the retired instance, whose results are old.
    owner: u64,
    /// Keyed by the eligible members in order: UDP flows, for one, may skip some.
    routes: HashMap<Vec<String>, Route>,
}

#[derive(Debug, Default)]
struct Route {
    current: String,
    held: HashMap<String, HashMap<u64, CancellationToken>>,
}

#[derive(Debug)]
pub(crate) struct Hold {
    routes: Arc<Mutex<Routes>>,
    eligible: Vec<String>,
    member: String,
    id: u64,
}

impl Drop for Hold {
    fn drop(&mut self) {
        if let Some(held) = self
            .routes
            .lock()
            .routes
            .get_mut(&self.eligible)
            .and_then(|route| route.held.get_mut(&self.member))
        {
            held.remove(&self.id);
        }
    }
}

impl Routes {
    pub(crate) fn current(&self, eligible: &[String]) -> Option<&str> {
        self.routes
            .get(eligible)
            .map(|route| route.current.as_str())
    }

    pub(crate) fn publish(&mut self, owner: u64) {
        self.owner = owner;
    }

    fn owned_by(&self, instance: u64) -> bool {
        self.owner == instance || self.owner == 0
    }

    /// Records that a connection with `token` is about to use `member`.
    pub(crate) fn hold(
        routes: &Arc<Mutex<Self>>,
        instance: u64,
        eligible: Vec<String>,
        member: &str,
        token: CancellationToken,
    ) -> Hold {
        let mut state = routes.lock();
        state.next += 1;
        let id = state.next;
        let owned = state.owned_by(instance);
        let route = state.routes.entry(eligible.clone()).or_default();
        if owned || route.current.is_empty() {
            member.clone_into(&mut route.current);
        }
        route
            .held
            .entry(member.to_owned())
            .or_default()
            .insert(id, token);
        Hold {
            routes: routes.clone(),
            eligible,
            member: member.to_owned(),
            id,
        }
    }

    /// Applies the results of the checks: the choice moves to the first working
    /// member, and connections on members that failed close. That includes a
    /// member the group already left by returning to a better one.
    pub(crate) fn checked(
        &mut self,
        instance: u64,
        healthy: &impl Fn(&str) -> bool,
        failed: &impl Fn(&str) -> bool,
    ) {
        if !self.owned_by(instance) {
            return;
        }
        for (eligible, route) in &mut self.routes {
            // With no working member the choice stays, and nothing closes.
            let Some(next) = eligible.iter().find(|name| healthy(name)) else {
                continue;
            };
            next.clone_into(&mut route.current);
            route.held.retain(|member, held| {
                let failed = failed(member);
                if failed {
                    held.values().for_each(CancellationToken::cancel);
                }
                !failed
            });
        }
    }

    pub(crate) fn in_use(&self) -> bool {
        self.routes
            .values()
            .any(|route| route.held.values().any(|held| !held.is_empty()))
    }
}
