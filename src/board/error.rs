//! Errors of the board store and their mapping to [`SdkError`].

use oms_sdk::SdkError;
use thiserror::Error;

/// Domain errors returned by [`BoardStore`](super::BoardStore).
#[derive(Debug, Error)]
pub enum BoardError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("board monotonic watermark clock overflow")]
    ClockOverflow,

    #[error("authentication failed: {0}")]
    AuthenticationFailed(String),

    #[error("identity spoof rejected: claimed `{claimed_handle}`, authenticated `{actual_handle}`")]
    IdentitySpoofRejected {
        claimed_handle: String,
        actual_handle: String,
    },

    #[error("invalid Ed25519 signature: {0}")]
    InvalidSignature(String),

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error(
        "rate limit exceeded for `{handle}`: max {limit} mutations per {window_ms}ms (retry after {retry_after_ms}ms)"
    )]
    RateLimitExceeded {
        handle: String,
        limit: u64,
        window_ms: u64,
        retry_after_ms: u64,
    },

    #[error("mutation budget exhausted for `{handle}`")]
    BudgetExhausted { handle: String },

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("precondition failed: {0}")]
    PreconditionFailed(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("turf lock conflict on `{scope}`: currently held by `{holder}`")]
    LockConflict { scope: String, holder: String },

    #[error(
        "rollup watermark {rollup_watermark} exceeds current board watermark {current_watermark}"
    )]
    FutureRollupWatermark {
        rollup_watermark: u64,
        current_watermark: u64,
    },

    #[error("missing rollup provenance source `{kind}:{id}`")]
    MissingRollupSource { kind: String, id: u64 },

    #[error("self-voting on own post is prohibited")]
    SelfVoteRejected,
}

impl From<BoardError> for SdkError {
    fn from(err: BoardError) -> Self {
        match err {
            BoardError::AuthenticationFailed(_)
            | BoardError::IdentitySpoofRejected { .. }
            | BoardError::InvalidSignature(_)
            | BoardError::PermissionDenied(_)
            | BoardError::RateLimitExceeded { .. }
            | BoardError::BudgetExhausted { .. } => Self::CapabilityDenied(err.to_string()),
            BoardError::NotFound(msg) => Self::NotFound(msg),
            BoardError::InvalidArgument(_)
            | BoardError::PreconditionFailed(_)
            | BoardError::LockConflict { .. }
            | BoardError::FutureRollupWatermark { .. }
            | BoardError::MissingRollupSource { .. }
            | BoardError::SelfVoteRejected => Self::InvalidArgument(err.to_string()),
            BoardError::ClockOverflow
            | BoardError::Sqlite(_)
            | BoardError::Json(_)
            | BoardError::Io(_) => Self::Internal(err.to_string()),
        }
    }
}
