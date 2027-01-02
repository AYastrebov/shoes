//! What the Clash API reports as failing while the configuration itself is fine.

use std::io;
use std::sync::Arc;

use serde::Serialize;
use tokio::sync::watch;

/// One thing that either works or fails, with the kind of its failure. Shared by
/// every generation that has it, so a reload does not forget the state.
#[derive(Debug, Default)]
pub(crate) struct Fault(watch::Sender<FaultState>);

#[derive(Clone, Copy, Debug, Default)]
struct FaultState {
    successes: u64,
    error: Option<&'static str>,
}

impl Fault {
    /// Passed to [`Self::failed`] by an attempt that started now.
    pub(crate) fn successes(&self) -> u64 {
        self.0.borrow().successes
    }

    pub(crate) fn succeeded(&self) {
        self.0.send_if_modified(|state| {
            state.successes += 1;
            state.error.take().is_some()
        });
    }

    /// Counts only when nothing succeeded since the attempt started. An attempt
    /// that outlived an outage says nothing about the present.
    pub(crate) fn failed(&self, successes: u64, error: &'static str) {
        self.0.send_if_modified(|state| {
            let counts = state.successes == successes && state.error.is_none();
            if counts {
                state.error = Some(error);
            }
            counts
        });
    }

    pub(crate) fn error(&self) -> Option<&'static str> {
        self.0.borrow().error
    }
}

/// What a generation can report, by name.
#[derive(Default)]
pub(crate) struct Health {
    pub(crate) dns: Vec<(String, Arc<Fault>)>,
    pub(crate) rule_cache: Vec<(String, Arc<Fault>)>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Report<'a> {
    dns: Vec<Failing<'a>>,
    rule_cache: Vec<Failing<'a>>,
}

#[derive(Serialize)]
struct Failing<'a> {
    name: &'a str,
    error: &'static str,
}

fn failing(faults: &[(String, Arc<Fault>)]) -> Vec<Failing<'_>> {
    faults
        .iter()
        .filter_map(|(name, fault)| {
            Some(Failing {
                name,
                error: fault.error()?,
            })
        })
        .collect()
}

impl Health {
    pub(crate) fn report(&self) -> Report<'_> {
        Report {
            dns: failing(&self.dns),
            rule_cache: failing(&self.rule_cache),
        }
    }

    /// Resolves at the first change after this call.
    pub(crate) fn changed(&self) -> impl Future<Output = ()> + Send + use<> {
        let changes: Vec<_> = self
            .dns
            .iter()
            .chain(&self.rule_cache)
            .map(|(_, fault)| {
                let mut receiver = fault.0.subscribe();
                Box::pin(async move {
                    // The sender lives as long as the generation that is followed.
                    if receiver.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                })
            })
            .collect();
        async move {
            if changes.is_empty() {
                std::future::pending::<()>().await;
            }
            futures::future::select_all(changes).await;
        }
    }
}

/// Extends the words of reload errors by those a network or a disk can cause.
pub(crate) fn error_kind(error: &io::Error) -> &'static str {
    use io::ErrorKind;
    match error.kind() {
        ErrorKind::ConnectionRefused => "connection_refused",
        ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::BrokenPipe
        | ErrorKind::NotConnected
        | ErrorKind::UnexpectedEof => "connection_lost",
        ErrorKind::NetworkUnreachable | ErrorKind::NetworkDown => "network_unreachable",
        ErrorKind::HostUnreachable => "host_unreachable",
        ErrorKind::StorageFull | ErrorKind::QuotaExceeded => "storage_full",
        ErrorKind::ReadOnlyFilesystem => "read_only_filesystem",
        _ => super::reload::error_kind(error),
    }
}

#[cfg(test)]
mod tests {
    use futures::FutureExt;

    use super::*;

    #[test]
    fn a_failure_counts_until_the_next_success_and_only_without_one_since_it_started() {
        let fault = Arc::new(Fault::default());
        let health = Health {
            dns: vec![
                ("main".into(), fault.clone()),
                ("other".into(), Arc::default()),
            ],
            rule_cache: Vec::new(),
        };
        let report = || serde_json::to_value(health.report()).unwrap();
        let healthy = serde_json::json!({"dns":[],"ruleCache":[]});
        assert_eq!(report(), healthy);

        let started = fault.successes();
        fault.succeeded();
        fault.failed(started, "timed_out");
        assert_eq!(report(), healthy);

        let mut changed = Box::pin(health.changed());
        assert!((&mut changed).now_or_never().is_none());
        fault.failed(fault.successes(), "timed_out");
        assert!((&mut changed).now_or_never().is_some());
        // Only the transition is a change, so the first reason stays.
        let mut changed = Box::pin(health.changed());
        fault.failed(fault.successes(), "connection_refused");
        assert!((&mut changed).now_or_never().is_none());
        assert_eq!(
            report(),
            serde_json::json!({"dns":[{"name":"main","error":"timed_out"}],"ruleCache":[]})
        );
        fault.succeeded();
        assert!((&mut changed).now_or_never().is_some());
        assert_eq!(report(), healthy);
    }
}
