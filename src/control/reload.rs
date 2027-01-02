//! What the Clash API reports about configuration reloads.

use std::io;

use serde::Serialize;

/// The accepted configuration and the outcome of the latest reload attempt.
/// It changes only when an attempt is over, so it never names a candidate that
/// can still be rolled back.
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReloadStatus {
    pub generation: u64,
    pub config_sha256: Vec<String>,
    /// Finished attempts, accepted or refused, since the process started.
    pub attempts: u64,
    pub last: Option<ReloadOutcome>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReloadOutcome {
    pub applied: bool,
    /// Absent when the files could not be read.
    pub config_sha256: Option<Vec<String>>,
    pub error: Option<ReloadError>,
}

/// Fixed words only. Error messages quote configuration values, which can be
/// secrets, so they stay in the log.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct ReloadError {
    pub stage: ReloadStage,
    pub kind: &'static str,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ReloadStage {
    Read,
    Parse,
    Prepare,
    Activate,
}

impl ReloadError {
    pub fn new(stage: ReloadStage, error: &io::Error) -> Self {
        Self {
            stage,
            kind: error_kind(error),
        }
    }
}

pub(crate) fn error_kind(error: &io::Error) -> &'static str {
    use io::ErrorKind;
    match error.kind() {
        ErrorKind::InvalidInput => "invalid_input",
        ErrorKind::InvalidData => "invalid_data",
        ErrorKind::NotFound => "not_found",
        ErrorKind::PermissionDenied => "permission_denied",
        ErrorKind::AlreadyExists => "already_exists",
        ErrorKind::AddrInUse => "address_in_use",
        ErrorKind::AddrNotAvailable => "address_not_available",
        ErrorKind::TimedOut => "timed_out",
        ErrorKind::Unsupported => "unsupported",
        _ => "other",
    }
}

/// SHA-256 of each file in command-line order, as `sha256sum` prints it.
pub fn digests(contents: &[Vec<u8>]) -> Vec<String> {
    contents
        .iter()
        .map(|bytes| {
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect()
        })
        .collect()
}

impl ReloadStatus {
    pub fn started(generation: u64, config_sha256: Vec<String>) -> Self {
        Self {
            generation,
            config_sha256,
            ..Self::default()
        }
    }

    pub fn applied(&mut self, generation: u64, config_sha256: Vec<String>) {
        self.generation = generation;
        self.config_sha256.clone_from(&config_sha256);
        self.finish(true, Some(config_sha256), None);
    }

    pub fn refused(&mut self, config_sha256: Option<Vec<String>>, error: ReloadError) {
        self.finish(false, config_sha256, Some(error));
    }

    fn finish(
        &mut self,
        applied: bool,
        config_sha256: Option<Vec<String>>,
        error: Option<ReloadError>,
    ) {
        self.attempts += 1;
        self.last = Some(ReloadOutcome {
            applied,
            config_sha256,
            error,
        });
    }
}
