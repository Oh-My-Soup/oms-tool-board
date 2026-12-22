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

mod blob;
mod briefing;
mod claim;
mod error;
mod identity;
mod inbox;
mod post;
mod post_type;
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

pub use blob::{BlobEntry, MAX_BLOB_BYTES};
pub use briefing::BoardBriefing;
pub use claim::{BoardClaim, BoardEdge, ClaimStanding, ClaimView, DistinctClaimEdge, ProbeHit};
pub use error::BoardError;
pub use identity::{AgentAuth, AgentCredentials, derive_tripcode_handle, derive_tripcode_suffix};
pub use inbox::{AckReceipt, InboxItem, WatchKind};
pub use post::{BoardPost, MAX_POST_BODY_BYTES, PostRequest};
pub use post_type::{EpistemicBasis, PostType, validate_epistemic_tier};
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
