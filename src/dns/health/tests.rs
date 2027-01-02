use std::sync::atomic::{AtomicUsize, Ordering};

use hickory_resolver::net::{DnsError, NoRecords};
use hickory_resolver::proto::op::{Message, Query, ResponseCode};

use super::*;
use crate::dns::composite_resolver::CompositeResolver;
use crate::dns::exchange::net_error;

const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug)]
enum Reply {
    Addresses,
    Cached,
    Code(ResponseCode),
    Silence,
    Fails(io::ErrorKind),
    BadHandshake,
    Exhausted,
    Bootstrap,
    Busy,
    SystemLookup,
}

/// One server that gives the replies in turn and repeats the last one.
#[derive(Debug)]
struct Server {
    replies: Vec<Reply>,
    asked: AtomicUsize,
}

impl Server {
    fn reply(&self) -> Reply {
        let asked = self.asked.fetch_add(1, Ordering::Relaxed);
        self.replies[asked.min(self.replies.len() - 1)]
    }
}

async fn fail(reply: Reply) -> io::Error {
    if !matches!(reply, Reply::Cached) {
        tokio::task::yield_now().await;
    }
    let refused = || NetError::Dns(DnsError::ResponseCode(ResponseCode::Refused));
    match reply {
        Reply::Silence => {
            tokio::time::sleep(TIMEOUT).await;
            io::ErrorKind::TimedOut.into()
        }
        Reply::Fails(kind) => kind.into(),
        Reply::BadHandshake => io::Error::other(NetError::Msg("bad handshake".into())),
        Reply::Exhausted => crate::resources::exhausted(),
        // The proxy to the server has a name that the bootstrap resolver refused.
        Reply::Bootstrap => net_error(NetError::Io(Arc::new(io::Error::other(refused())))),
        Reply::Busy => net_error(NetError::Busy),
        Reply::SystemLookup => io::Error::other("failed to lookup address information"),
        Reply::Code(ResponseCode::NXDomain) => io::Error::other(NetError::from(NoRecords::new(
            Query::default(),
            ResponseCode::NXDomain,
        ))),
        Reply::Code(code) => io::Error::other(NetError::Dns(DnsError::ResponseCode(code))),
        Reply::Addresses | Reply::Cached => unreachable!(),
    }
}

impl Resolver for Server {
    fn request_timeout(&self) -> Option<Duration> {
        Some(TIMEOUT)
    }

    fn resolve_location(&self, _: &NetLocation) -> ResolveFuture {
        let reply = self.reply();
        Box::pin(async move {
            if matches!(reply, Reply::Addresses) {
                tokio::task::yield_now().await;
            }
            match reply {
                Reply::Addresses | Reply::Cached => Ok(vec!["192.0.2.1:443".parse().unwrap()]),
                reply => Err(fail(reply).await),
            }
        })
    }

    fn exchange(&self, request: Vec<u8>) -> DnsExchangeFuture {
        let reply = self.reply();
        Box::pin(async move {
            let code = match reply {
                Reply::Addresses | Reply::Cached => ResponseCode::NoError,
                Reply::Code(code) => code,
                reply => return Err(fail(reply).await),
            };
            tokio::task::yield_now().await;
            let request = Message::from_vec(&request).unwrap();
            Ok(
                Message::error_msg(request.metadata.id, request.metadata.op_code, code)
                    .to_vec()
                    .unwrap(),
            )
        })
    }
}

fn observed_group(servers: Vec<Vec<Reply>>) -> (Arc<dyn Resolver>, Arc<Fault>) {
    let fault = Arc::new(Fault::default());
    let servers = servers
        .into_iter()
        .map(|replies| {
            let asked = AtomicUsize::new(0);
            server(Arc::new(Server { replies, asked }), &fault)
        })
        .collect();
    (
        group(Arc::new(CompositeResolver::new(servers)), &fault),
        fault,
    )
}

fn question() -> Vec<u8> {
    let mut message = Message::query();
    message.add_query(Query::default());
    message.to_vec().unwrap()
}

fn location() -> NetLocation {
    NetLocation::from_str("example.com:443", None).unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_group_fails_only_when_no_server_gave_any_answer() {
    use Reply::*;
    let refused = Fails(io::ErrorKind::ConnectionRefused);
    for (servers, expected) in [
        (vec![Addresses], None),
        (vec![Silence, Addresses], None),
        (vec![Code(ResponseCode::NXDomain)], None),
        (vec![Code(ResponseCode::ServFail)], None),
        // The composite returns the error of the last server.
        (vec![Code(ResponseCode::NXDomain), Silence], None),
        (vec![Code(ResponseCode::ServFail), refused], None),
        (vec![Silence], Some("timed_out")),
        (vec![Silence, refused], Some("connection_refused")),
        (vec![BadHandshake], Some("other")),
        (vec![Bootstrap], Some("other")),
        // Not the servers' doing, or not known to be.
        (vec![Exhausted], None),
        (vec![Fails(io::ErrorKind::Interrupted)], None),
        (vec![Fails(io::ErrorKind::Unsupported)], None),
        (vec![Fails(io::ErrorKind::InvalidInput)], None),
        (vec![Busy], None),
        (vec![SystemLookup], None),
    ] {
        let label = format!("{servers:?}");
        let servers: Vec<_> = servers.into_iter().map(|reply| vec![reply]).collect();
        let (group, fault) = observed_group(servers.clone());
        let _ = group.resolve_location(&location()).await;
        assert_eq!(fault.error(), expected, "lookup {label}");
        let (group, fault) = observed_group(servers);
        let _ = group.exchange(question()).await;
        assert_eq!(fault.error(), expected, "exchange {label}");
    }
}

#[tokio::test(start_paused = true)]
async fn any_answer_but_a_cached_one_ends_the_failure() {
    for (reply, ends) in [
        (Reply::Addresses, true),
        (Reply::Code(ResponseCode::NXDomain), true),
        (Reply::Code(ResponseCode::ServFail), true),
        (Reply::Cached, false),
        (Reply::SystemLookup, false),
    ] {
        let (group, fault) = observed_group(vec![vec![Reply::Silence, reply]]);
        let _ = group.resolve_location(&location()).await;
        assert_eq!(fault.error(), Some("timed_out"));
        let _ = group.resolve_location(&location()).await;
        assert_eq!(fault.error().is_none(), ends, "{reply:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_query_says_nothing_when_dropped_hurried_or_overtaken_by_an_answer() {
    let (group, fault) = observed_group(vec![vec![Reply::Silence]]);
    let dropped = tokio::time::timeout(TIMEOUT / 2, group.resolve_location(&location())).await;
    assert!(dropped.is_err());
    assert_eq!(fault.error(), None, "dropped");

    let hurried = group.exchange_with_deadline(question(), Instant::now() + TIMEOUT / 2);
    assert!(hurried.await.is_err());
    assert_eq!(fault.error(), None, "hurried");

    // The configured timeout runs out first, as it does for DNS taken from a TUN.
    let patient = group.exchange_with_deadline(question(), Instant::now() + TIMEOUT * 3);
    assert!(patient.await.is_err());
    assert_eq!(fault.error(), Some("timed_out"), "patient");

    let (group, fault) = observed_group(vec![vec![Reply::Silence, Reply::Addresses]]);
    let location = location();
    let slow = group.resolve_location(&location);
    let quick = group.resolve_location(&location);
    let (slow, quick) = tokio::join!(slow, quick);
    assert!(slow.is_err() && quick.is_ok());
    assert_eq!(fault.error(), None, "overtaken");
}
