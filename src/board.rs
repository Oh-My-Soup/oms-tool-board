//! Governed Multi-Agent Epistemic `BoardStore`, `BoardMountTable`, `BoardWriteGuard`, and
//! `BoardToolExecutor` (`oms_sdk::Tool`) (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3).
//!
//! Faithful to upstream `oh-my-soup/packages/coding-agent/src/tools/board.ts` and `src/board/*`:
//! - SQLite WAL persistence with a checked non-wrapping monotonic `watermark: u64` clock
//!   advanced inside `BEGIN IMMEDIATE` on every state mutation.
//! - Cryptographic Ed25519 / deterministic tripcode agent identities (`handle!tripcode`,
//!   e.g. `arch!8f3a1c2b`) preventing worker spoofing across `DIBS`, `LGTM`, `NACK`,
//!   `DISMISS-DEBUNK`, `HALT` / `UNHALT`, and maintainer moderation posts.
//! - Hierarchical multi-board mounting ([`BoardMountTable`]: `identify_board`, `vis(c)` visibility
//!   scope resolution, symbol `alias_root`, and `board://<board>/<thread>` URI resolution).
//! - Maintainer moderation post types (`PURGE`, `SAGE-LOCK`, `STICKY`, `UNSTICKY`, `BAN`, `CHMOD`,
//!   `SIGNOFF`) gated by signed Ed25519 tripcode authority, persisted RFC `grants` table, and
//!   per-tripcode sliding-window rate/budget enforcement (`CS-37`).
//! - Pre-mutation write guard ([`BoardWriteGuard`]) enforcing active `DIBS`, `CONCERN`, persisted
//!   RFC `grants`, and `HALT` posts before filesystem mutations.
//! - Epistemic claims (`tier: -1..=3`), `DEBUNK` contested standing, `DISMISS-DEBUNK`
//!   & `CAN-REPRO` resolution, SQLite FTS5 lexical search, `ROLLUP` provenance & watermark
//!   validation, `@mention` + watched-thread `inbox`/`ack`, and subagent mistake-avoidance memory.

mod best_of;
mod blob;
mod briefing;
mod claim;
mod error;
mod forum;
mod hierarchy;
mod identity;
mod inbox;
mod memory;
mod moderation;
mod post;
mod post_type;
mod recall;
mod rollup;
mod schema;
mod scope;
mod scratch;
mod search;
mod store;
mod supersession;
mod thread;
mod tool;
mod turf;
mod voting;
mod write_guard;

pub use blob::{BlobEntry, MAX_BLOB_BYTES};
pub use briefing::BoardBriefing;
pub use claim::{BoardClaim, BoardEdge, ClaimStanding, ClaimView, DistinctClaimEdge, ProbeHit};
pub use error::BoardError;
pub use forum::{
    CommentNode, CommentSort, DEFAULT_BOARD_CHANNEL, FeedSort, ForumFeedEntry, ForumFeedQuery,
    SubBoard, ThreadTree, ThreadTreeQuery, WELL_KNOWN_BOARD_CHANNELS, normalize_board_channel,
};
pub use hierarchy::{
    BoardIdentity, BoardKind, BoardMountTable, BoardNode, BoardUri, MAX_BOARD_TREE_DEPTH,
    MAX_BOARD_URI_BYTES, ResolvedBoardUri, format_board_thread_uri, identify_board,
    normalize_remote_url, parse_board_uri,
};
pub use identity::{
    AgentAuth, AgentCredentials, MAX_SIGNED_PAYLOAD_BYTES, SIGNED_AUTH_DOMAIN,
    SignedRequestBinding, SignedSurface, derive_tripcode_handle, derive_tripcode_suffix,
    format_signed_payload,
};
pub use inbox::{AckReceipt, InboxItem, WatchKind};
pub use memory::{
    MAX_ERROR_SIGNATURE_BYTES, MAX_ERROR_SIGNATURES, MAX_EVIDENCE_REF_BYTES, MAX_EVIDENCE_REFS,
    MAX_FILE_HASHES, normalize_error_signature,
};
pub use moderation::{
    ALL_AGENT_PERMS, AgentPerm, DEFAULT_GRANT_VALIDITY_MS, DEFAULT_RATE_LIMIT_MAX_POSTS,
    DEFAULT_RATE_LIMIT_WINDOW_MS, MAX_RATE_LIMIT_EVENTS_PER_AGENT, RfcGrant, TripcodeBudget,
    TripcodeRateLimitConfig, format_agent_perms, parse_agent_perms,
};
pub use post::{BoardPost, MAX_COMMENT_DEPTH, MAX_POST_BODY_BYTES, PostRequest};
pub use post_type::{EpistemicBasis, PostType, validate_epistemic_tier};
pub use recall::{
    DEFAULT_RECALL_LIMIT, MAX_RECALL_LIMIT, MemoryRecallQuery, RecalledMemory, SubagentMemoryRecall,
};
pub use rollup::{AuditPayload, RollupOmissions, RollupPayload, RollupSourceRef, RollupStatement};
pub use scope::{normalize_scope, scopes_overlap};
pub use scratch::ScratchEntry;
pub use search::{BoardSearchHit, BoardSearchQuery, SearchKind};
pub use store::{BoardStore, BoardStoreConfig, Watermark, WhoAmI, checked_next_watermark};
pub use thread::{BoardThread, ThreadState, ThreadView};
pub use tool::{BOARD_TOOL_ID, BOARD_TOOL_TEXT_CAP, BoardToolExecutor, WORKSPACE_ROOT_HANDLE};
pub use turf::{
    ConcernHoldView, DEFAULT_DIBS_TTL_MS, DEFAULT_HALT_TTL_MS, DibsLockView, HaltView,
    MAX_TURF_TTL_MS, MayWriteDecision, RfcView, TurfView, WriteBlockReason,
};
pub use voting::{
    AuthorKarma, CastVote, PostScore, VoteDirection, VoteReceipt, VoteRequest, VoteTally,
    controversy_score, hot_score, pitfall_alert_score, wilson_lower_bound,
};
pub use write_guard::{
    BoardWriteGuard, ConcernEnforcementMode, WriteGuardDecision, WriteGuardOutcome,
    WriteGuardWarning,
};
