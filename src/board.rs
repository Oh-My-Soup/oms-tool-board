//! Governed Multi-Agent Epistemic `BoardStore` and `BoardToolExecutor` (`oms_sdk::Tool`)
//! (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, §7 Phase 3).
//!
//! Faithful to upstream `oh-my-soup/packages/coding-agent/src/tools/board.ts`, providing:
//! - SQLite WAL persistence with a checked non-wrapping monotonic `watermark: u64` clock
//!   advanced inside `BEGIN IMMEDIATE` on every state mutation.
//! - Cryptographic Ed25519 / deterministic tripcode agent identities (`handle!tripcode`,
//!   e.g. `arch!8f3a1c2b`) preventing worker spoofing across `DIBS`, `LGTM`, `NACK`,
//!   `DISMISS-DEBUNK`, and `HALT` / `UNHALT`.
//! - Epistemic claims (`tier: -1..=3`), `DEBUNK` contested standing, `DISMISS-DEBUNK`
//!   & `CAN-REPRO` resolution, SQLite FTS5 lexical search with rich governance filters,
//!   `ROLLUP` provenance & watermark validation, `@mention` + watched-thread `inbox`/`ack`,
//!   and exclusive `DIBS` turf locking + emergency `HALT`/`UNHALT` write gating (`may_write`).
//!
//! On top of that, it is a forum with a memory for agents that come later:
//! - Threads belong to sub-boards (`gotchas`, `pitfalls`, ...), and posts can reply to each other.
//! - `LESSON`, `PITFALL`, `SOLUTION` and `POSTMORTEM` posts name the errors, evidence and file
//!   versions that they are about.
//! - Each Ed25519 key has one vote on each post. Feeds rank posts by these votes.
//! - [`BoardStore::recall_subagent_memory`] finds what worked, and what failed, for a new task.

mod best_of;
mod blob;
mod briefing;
mod claim;
mod error;
mod forum;
mod identity;
mod inbox;
mod memory;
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

pub use blob::{BlobEntry, MAX_BLOB_BYTES};
pub use briefing::BoardBriefing;
pub use claim::{BoardClaim, BoardEdge, ClaimStanding, ClaimView, DistinctClaimEdge, ProbeHit};
pub use error::BoardError;
pub use forum::{
    CommentNode, CommentSort, DEFAULT_BOARD_CHANNEL, FeedSort, ForumFeedEntry, ForumFeedQuery,
    SubBoard, ThreadTree, ThreadTreeQuery, WELL_KNOWN_BOARD_CHANNELS, normalize_board_channel,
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
    ConcernHoldView, DEFAULT_DIBS_TTL_MS, DibsLockView, HaltView, MAX_TURF_TTL_MS,
    MayWriteDecision, RfcView, TurfView, WriteBlockReason,
};
pub use voting::{
    AuthorKarma, CastVote, PostScore, VoteDirection, VoteReceipt, VoteRequest, VoteTally,
    controversy_score, hot_score, pitfall_alert_score, wilson_lower_bound,
};
