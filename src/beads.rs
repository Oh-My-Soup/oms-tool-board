//! Native `BeadsRepository` and `BeadsToolExecutor` (`oms_sdk::Tool`)
//! (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, §7 Phase 3).
//!
//! Faithful to upstream `oh-my-soup/packages/coding-agent/src/tools/beads.ts` and
//! `src/beads/repository.ts`:
//! - SQLite WAL persistence (`<workspace>/.beads/oms-beads.sqlite`) for project issues,
//!   blocking dependency DAG edges, and persistent key-value project memory.
//! - Atomic `claim = true` contention control inside `BEGIN IMMEDIATE` setting
//!   `assignee` + `status = "in_progress"` ONLY when unassigned or already owned by
//!   the caller — rejecting concurrent double-claims fail-closed.
//! - Strict DAG acyclicity enforcement on `dep_add` and `create` via in-transaction DFS
//!   reachability, rejecting self-loops (`A -> A`) and cycles (`A -> B -> C -> A`)
//!   fail-closed with [`BeadsError::DependencyCycleDetected`].

mod claim;
mod error;
mod graph;
mod issue;
mod memory;
mod render;
mod repository;
mod schema;
mod timestamp;
mod tool;

pub use claim::UpdateIssueInput;
pub use error::BeadsError;
pub use graph::{BLOCKING_DEPENDENCY_TYPES, MAX_DEPENDENCY_TREE_LINES};
pub use issue::{
    BEADS_DETAIL_FIELD_CAP, BEADS_LIST_RESULT_CAP, BEADS_SHOW_ID_CAP, BeadsBlockerSummary,
    BeadsDependency, BeadsIssue, BeadsIssueStatus, BeadsIssueType, BeadsShowField,
    CreateIssueInput, PagedText, page_characters,
};
pub use memory::BeadsMemory;
pub use render::BEADS_DETAIL_PREVIEW_CAP;
pub use repository::{
    BEADS_DATABASE_FILE, BEADS_DIR_NAME, BeadsRepository, BeadsStats, sanitize_issue_prefix,
};
pub use tool::{
    BEADS_BATCH_ID_CAP, BEADS_TOOL_ID, BEADS_TOOL_TEXT_CAP, BEADS_WORKSPACE_ROOT_HANDLE,
    BeadsToolExecutor,
};
