//! Errors of the issue tracker and their mapping to [`SdkError`].

use std::path::PathBuf;

use oms_sdk::SdkError;
use thiserror::Error;

/// Errors returned by [`BeadsRepository`](super::BeadsRepository).
#[derive(Debug, Error)]
pub enum BeadsError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("native Beads is not initialized at `{0}`; run `init` first")]
    NotInitialized(PathBuf),

    #[error("issue not found: `{0}`")]
    IssueNotFound(String),

    #[error("memory not found: `{0}`")]
    MemoryNotFound(String),

    #[error("issue `{id}` is already claimed by `{holder}`")]
    AlreadyClaimed { id: String, holder: String },

    #[error("cannot claim issue `{id}` while status is `{status}`")]
    InvalidClaimState { id: String, status: String },

    #[error(
        "stale revision conflict on issue `{id}` (expected rev {expected}, actual rev {actual})"
    )]
    StaleRevision {
        id: String,
        expected: u64,
        actual: u64,
    },

    #[error(
        "dependency cycle detected adding `{child_id} -> {blocker_id}` (cycle: {})",
        cycle_path.join(" -> ")
    )]
    DependencyCycleDetected {
        child_id: String,
        blocker_id: String,
        cycle_path: Vec<String>,
    },

    #[error("beads configuration error: {0}")]
    Config(String),

    #[error("beads interchange error: {0}")]
    Interchange(String),

    #[error("beads git sync failed: {0}")]
    SyncFailed(String),

    #[error("beads capability denied: {0}")]
    CapabilityDenied(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}

impl From<BeadsError> for SdkError {
    fn from(err: BeadsError) -> Self {
        match err {
            BeadsError::IssueNotFound(_) | BeadsError::MemoryNotFound(_) => {
                Self::NotFound(err.to_string())
            }
            BeadsError::StaleRevision { .. } => Self::FenceConflict(err.to_string()),
            BeadsError::AlreadyClaimed { .. }
            | BeadsError::InvalidClaimState { .. }
            | BeadsError::DependencyCycleDetected { .. }
            | BeadsError::NotInitialized(_)
            | BeadsError::Config(_)
            | BeadsError::Interchange(_)
            | BeadsError::InvalidArgument(_) => Self::InvalidArgument(err.to_string()),
            BeadsError::CapabilityDenied(msg) => Self::CapabilityDenied(msg),
            BeadsError::Sqlite(_)
            | BeadsError::Json(_)
            | BeadsError::Io(_)
            | BeadsError::SyncFailed(_) => Self::Internal(err.to_string()),
        }
    }
}
