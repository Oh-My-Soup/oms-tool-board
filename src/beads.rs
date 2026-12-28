//! Native `BeadsRepository` and `BeadsToolExecutor` (`oms_sdk::Tool`)
//! (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3).
//!
//! Faithful to upstream `oh-my-soup/packages/coding-agent/src/tools/beads.ts`,
//! `src/beads/repository.ts`, and `src/beads/sync.ts`:
//! - SQLite WAL persistence (`<workspace>/.beads/oms-beads.sqlite`) for project issues,
//!   blocking dependency DAG edges, and persistent key-value project memory.
//! - Atomic `claim = true` contention control inside `BEGIN IMMEDIATE` setting
//!   `assignee` + `status = "in_progress"` ONLY when unassigned or already owned by
//!   the caller — rejecting concurrent double-claims fail-closed.
//! - Strict DAG acyclicity enforcement on `dep_add` and `create` via in-transaction DFS
//!   reachability, rejecting self-loops (`A -> A`) and cycles (`A -> B -> C -> A`)
//!   fail-closed with [`BeadsError::DependencyCycleDetected`].
//! - Isolated temporary Git branch synchronization (`refs/heads/oms-beads`), crash-safe atomic
//!   JSONL export/import merge, confined ancestor `.beads/` discovery, `.beads/config.yaml`
//!   settings loading, and confined incremental workspace code-graph indexing
//!   (`.beads/oms-graph.sqlite`).

mod claim;
pub mod code_graph;
mod config;
mod error;
mod graph;
mod interchange;
mod issue;
mod memory;
mod render;
mod repository;
mod schema;
mod sync;
mod timestamp;
mod tool;

pub use claim::UpdateIssueInput;
pub use code_graph::{
    BeadsCodeGraphIndexer, BeadsCodeGraphStore, CODE_GRAPH_DATABASE_FILE,
    CODE_GRAPH_SCHEMA_VERSION, CodeGraphChange, CodeGraphChangeKind, CodeGraphConfig,
    CodeGraphEdge, CodeGraphEdgeKind, CodeGraphError, CodeGraphFile, CodeGraphIndexReport,
    CodeGraphIndexRun, CodeGraphMode, CodeGraphQuery, CodeGraphQueryKind, CodeGraphQueryResult,
    CodeGraphStatusReport, CodeGraphSymbol, CodeGraphSymbolKind, DEFAULT_MAX_EDGES_PER_FILE,
    DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_FILES, DEFAULT_MAX_QUERY_RESULTS,
    DEFAULT_MAX_SYMBOLS_PER_FILE, DEFAULT_MAX_WALK_DEPTH, HARD_MAX_EDGES_PER_FILE,
    HARD_MAX_FILE_BYTES, HARD_MAX_FILES, HARD_MAX_QUERY_RESULTS, HARD_MAX_SYMBOLS_PER_FILE,
    MIN_CODE_GRAPH_WRITE_BUDGET_BYTES,
};
pub use config::{
    BEADS_CONFIG_FILES, BeadsConfig, DEFAULT_BEADS_SYNC_BRANCH, DEFAULT_BEADS_SYNC_REMOTE,
    MAX_ANCESTOR_SEARCH_DEPTH, MAX_BEADS_CONFIG_BYTES, MAX_BEADS_CONFIG_ENTRIES,
    discover_beads_init_root, discover_beads_root, load_beads_config, parse_beads_config_yaml,
};
pub use error::BeadsError;
pub use graph::{BLOCKING_DEPENDENCY_TYPES, MAX_DEPENDENCY_TREE_LINES};
pub use interchange::{
    BEADS_INTERCHANGE_JOURNAL_FILE, BEADS_ISSUES_JSONL_FILE, BEADS_MEMORIES_JSONL_FILE,
    BeadsInterchangeSnapshot, BeadsMergeReport, MAX_INTERCHANGE_BYTES, MAX_INTERCHANGE_RECORDS,
};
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
pub use sync::{BEADS_SYNC_REF, BeadsSyncOptions, BeadsSyncReport, MAX_BEADS_SYNC_ATTEMPTS};
pub use tool::{
    BEADS_BATCH_ID_CAP, BEADS_GIT_PROGRAM_HANDLE, BEADS_TOOL_ID, BEADS_TOOL_TEXT_CAP,
    BEADS_WORKSPACE_ROOT_HANDLE, BeadsToolExecutor,
};
