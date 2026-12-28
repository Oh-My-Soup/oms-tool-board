//! Typed errors for the Beads workspace code-graph index and their SDK/Beads mappings.

use std::path::PathBuf;

use oms_platform_fs_safe::FsSafeError;
use oms_sdk::SdkError;
use thiserror::Error;

use crate::beads::error::BeadsError;

/// Typed errors returned by [`BeadsCodeGraphStore`](super::BeadsCodeGraphStore) and
/// [`BeadsCodeGraphIndexer`](super::BeadsCodeGraphIndexer).
#[derive(Debug, Error)]
pub enum CodeGraphError {
    /// Underlying SQLite error.
    #[error("code-graph sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// Underlying filesystem I/O error.
    #[error("code-graph io error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization error.
    #[error("code-graph json error: {0}")]
    Json(#[from] serde_json::Error),

    /// Confined filesystem traversal or bounded read error.
    #[error("code-graph confined filesystem error: {0}")]
    FsSafe(#[from] FsSafeError),

    /// Invalid configuration or pre-allocation cap violation (`CS-37`).
    #[error("invalid code-graph configuration: {0}")]
    InvalidConfig(String),

    /// Invalid workspace-relative path or query argument.
    #[error("invalid code-graph path: {0}")]
    InvalidPath(String),

    /// Symlink or non-regular file rejected fail-closed.
    #[error("code-graph symlink or unsafe entry rejected: {0}")]
    SymlinkRejected(String),

    /// Another index run is currently active and has not timed out.
    #[error("a code-graph index run is already in progress (`{run_id}`)")]
    RunInProgress { run_id: String },

    /// Run handle was unexpectedly finished or aborted before completion.
    #[error("code-graph index run is no longer active (`{run_id}`)")]
    RunNotActive { run_id: String },

    /// Workspace directory does not exist or is not accessible.
    #[error("code-graph workspace not found at `{0}`")]
    WorkspaceNotFound(PathBuf),

    /// Explicit filesystem capability was missing or insufficient (`R13`).
    #[error("code-graph capability denied: {0}")]
    CapabilityDenied(String),

    /// Granted `FsWrite.max_write_bytes` budget was exceeded by actual database/sidecar writes.
    #[error(
        "code-graph write budget exceeded ({written_bytes} bytes written > {limit_bytes} byte grant)"
    )]
    WriteBudgetExceeded {
        written_bytes: u64,
        limit_bytes: u64,
    },

    /// Cooperative cancellation interrupted an in-flight code-graph index or query operation.
    #[error("code-graph operation cancelled")]
    Cancelled,

    /// Checked integer arithmetic overflowed.
    #[error("code-graph arithmetic overflow while computing `{0}`")]
    ArithmeticOverflow(&'static str),

    /// Internal SQLite connection mutex was poisoned.
    #[error("code-graph sqlite connection mutex poisoned")]
    LockPoisoned,
}

impl From<CodeGraphError> for BeadsError {
    fn from(err: CodeGraphError) -> Self {
        match err {
            CodeGraphError::Sqlite(inner) => Self::Sqlite(inner),
            CodeGraphError::Io(inner) => Self::Io(inner),
            CodeGraphError::Json(inner) => Self::Json(inner),
            CodeGraphError::CapabilityDenied(msg) => Self::CapabilityDenied(msg),
            CodeGraphError::WriteBudgetExceeded { .. } => Self::CapabilityDenied(err.to_string()),
            CodeGraphError::SymlinkRejected(msg) | CodeGraphError::InvalidConfig(msg) => {
                Self::Config(msg)
            }
            CodeGraphError::InvalidPath(msg) => Self::InvalidArgument(msg),
            CodeGraphError::FsSafe(inner) => Self::Config(inner.to_string()),
            CodeGraphError::RunInProgress { .. }
            | CodeGraphError::RunNotActive { .. }
            | CodeGraphError::WorkspaceNotFound(_)
            | CodeGraphError::Cancelled
            | CodeGraphError::ArithmeticOverflow(_)
            | CodeGraphError::LockPoisoned => Self::InvalidArgument(err.to_string()),
        }
    }
}

impl From<CodeGraphError> for SdkError {
    fn from(err: CodeGraphError) -> Self {
        let message = oms_sdk::sanitize_terminal_text(&err.to_string());
        match err {
            CodeGraphError::CapabilityDenied(_) | CodeGraphError::WriteBudgetExceeded { .. } => {
                Self::CapabilityDenied(message)
            }
            CodeGraphError::Cancelled => Self::Cancelled(message),
            CodeGraphError::InvalidConfig(_)
            | CodeGraphError::InvalidPath(_)
            | CodeGraphError::SymlinkRejected(_)
            | CodeGraphError::RunInProgress { .. }
            | CodeGraphError::WorkspaceNotFound(_)
            | CodeGraphError::FsSafe(
                FsSafeError::SymlinkBlocked { .. }
                | FsSafeError::PathEscape { .. }
                | FsSafeError::PathTraversal { .. }
                | FsSafeError::AbsolutePathNotAllowed { .. }
                | FsSafeError::InvalidPath { .. },
            ) => Self::InvalidArgument(message),
            CodeGraphError::Sqlite(_)
            | CodeGraphError::Io(_)
            | CodeGraphError::Json(_)
            | CodeGraphError::FsSafe(_)
            | CodeGraphError::RunNotActive { .. }
            | CodeGraphError::ArithmeticOverflow(_)
            | CodeGraphError::LockPoisoned => Self::Internal(message),
        }
    }
}
