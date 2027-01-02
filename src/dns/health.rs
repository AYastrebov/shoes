//! Tells whether the servers of a DNS group answer, from the outcome of its queries.

use std::io;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use hickory_resolver::net::NetError;
use tokio::time::Instant;

use crate::address::NetLocation;
use crate::control::health::{Fault, error_kind};
use crate::resolver::{DnsExchangeFuture, ResolveFuture, Resolver};

/// Notes each answer of a server, or of a pool of servers.
pub(super) fn server(inner: Arc<dyn Resolver>, fault: &Arc<Fault>) -> Arc<dyn Resolver> {
    observed(inner, fault, Scope::Server)
}

/// Notes each query that none of the group's servers answered.
pub(super) fn group(inner: Arc<dyn Resolver>, fault: &Arc<Fault>) -> Arc<dyn Resolver> {
    observed(inner, fault, Scope::Group)
}

fn observed(inner: Arc<dyn Resolver>, fault: &Arc<Fault>, scope: Scope) -> Arc<dyn Resolver> {
    Arc::new(ObservedResolver {
        inner,
        fault: fault.clone(),
        scope,
    })
}

#[derive(Clone, Copy)]
enum Scope {
    Server,
    Group,
}

struct ObservedResolver {
    inner: Arc<dyn Resolver>,
    fault: Arc<Fault>,
    scope: Scope,
}

impl std::fmt::Debug for ObservedResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

/// Whether the error reports a DNS response. SERVFAIL is one: it is about one name,
/// and the server may well serve others. A response further down the chain is not,
/// as it came from the bootstrap resolver.
fn is_answer(error: &io::Error) -> bool {
    let cause = error.get_ref().and_then(|cause| cause.downcast_ref());
    matches!(cause, Some(NetError::Dns(_)))
}

/// The kind of a failure to get an answer, or `None` when the error does not blame
/// the servers: a local limit, a request no server was asked, or a system lookup,
/// which does not say why it failed.
fn unanswered(error: &io::Error) -> Option<&'static str> {
    use io::ErrorKind::{InvalidInput, Unsupported, WouldBlock};
    if is_answer(error)
        || crate::resources::is_exhausted(error)
        || matches!(error.kind(), InvalidInput | Unsupported | WouldBlock)
    {
        return None;
    }
    let kind = error_kind(error);
    (kind != "other" || crate::resources::find_cause::<NetError>(error).is_some()).then_some(kind)
}

impl ObservedResolver {
    /// A query its caller drops is not counted, as it never ends here.
    async fn observe<T>(
        scope: Scope,
        fault: Arc<Fault>,
        deadline: Option<Instant>,
        mut query: impl Future<Output = io::Result<T>> + Unpin,
    ) -> io::Result<T> {
        let successes = fault.successes();
        let (result, at_once) = match futures::poll!(&mut query) {
            Poll::Ready(result) => (result, true),
            Poll::Pending => (query.await, false),
        };
        match (scope, &result) {
            // An answer without waiting came from a cache or a literal address.
            (Scope::Server, _) if at_once => {}
            (Scope::Server, Ok(_)) => fault.succeeded(),
            (Scope::Server, Err(error)) if is_answer(error) => fault.succeeded(),
            // The caller left before the servers had their configured time.
            (Scope::Group, Err(error))
                if error.kind() == io::ErrorKind::TimedOut
                    && deadline.is_some_and(|deadline| Instant::now() >= deadline) => {}
            (Scope::Group, Err(error)) => {
                if let Some(kind) = unanswered(error) {
                    fault.failed(successes, kind);
                }
            }
            _ => {}
        }
        result
    }
}

impl Resolver for ObservedResolver {
    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        let query = self.inner.resolve_location(location);
        Box::pin(Self::observe(self.scope, self.fault.clone(), None, query))
    }

    fn request_timeout(&self) -> Option<Duration> {
        self.inner.request_timeout()
    }

    fn retire(&self) {
        self.inner.retire();
    }

    fn fake_dns_context(&self) -> Option<Arc<super::DnsContext>> {
        self.inner.fake_dns_context()
    }

    fn exchange(&self, request: Vec<u8>) -> DnsExchangeFuture {
        let query = self.inner.exchange(request);
        Box::pin(Self::observe(self.scope, self.fault.clone(), None, query))
    }

    fn exchange_with_deadline(&self, request: Vec<u8>, deadline: Instant) -> DnsExchangeFuture {
        let configured = self
            .request_timeout()
            .and_then(|timeout| Instant::now().checked_add(timeout));
        let shorter = configured
            .is_none_or(|configured| deadline < configured)
            .then_some(deadline);
        let query = self.inner.exchange_with_deadline(request, deadline);
        Box::pin(Self::observe(
            self.scope,
            self.fault.clone(),
            shorter,
            query,
        ))
    }
}

#[cfg(test)]
mod tests;
