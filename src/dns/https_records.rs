//! `global_settings.dns_https_records: suppress`.

use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::proto::op::{MessageType, OpCode, ResponseCode};
use hickory_resolver::proto::rr::RecordType;

use crate::address::NetLocation;
use crate::resolver::{DnsExchangeFuture, ResolveFuture, Resolver};

use super::fake_ip::responder::response;

/// Answers HTTPS and SVCB queries empty without asking the inner resolver.
#[derive(Debug)]
pub(super) struct SuppressHttpsRecords(pub(super) Arc<dyn Resolver>);

fn empty_answer(bytes: &[u8]) -> Option<std::io::Result<Vec<u8>>> {
    let request = super::message::decode(bytes).ok()?;
    let suppressed = request.metadata.message_type == MessageType::Query
        && request.metadata.op_code == OpCode::Query
        && matches!(
            request.queries.as_slice(),
            [query] if matches!(query.query_type, RecordType::HTTPS | RecordType::SVCB)
        );
    suppressed.then(|| {
        response(&request, ResponseCode::NoError)
            .to_vec()
            .map_err(std::io::Error::other)
    })
}

impl Resolver for SuppressHttpsRecords {
    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        self.0.resolve_location(location)
    }

    fn request_timeout(&self) -> Option<Duration> {
        self.0.request_timeout()
    }

    fn retire(&self) {
        self.0.retire();
    }

    fn fake_dns_context(&self) -> Option<Arc<super::DnsContext>> {
        self.0.fake_dns_context()
    }

    fn exchange(&self, request: Vec<u8>) -> DnsExchangeFuture {
        match empty_answer(&request) {
            Some(answer) => Box::pin(async move { answer }),
            None => self.0.exchange(request),
        }
    }

    fn exchange_with_deadline(
        &self,
        request: Vec<u8>,
        deadline: tokio::time::Instant,
    ) -> DnsExchangeFuture {
        match empty_answer(&request) {
            Some(answer) => Box::pin(async move { answer }),
            None => self.0.exchange_with_deadline(request, deadline),
        }
    }
}
