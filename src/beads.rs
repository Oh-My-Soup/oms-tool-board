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

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use oms_beads_kernel::{
    claim::{
        atomic_claim_bead as kernel_atomic_claim_bead, close_bead as kernel_close_bead,
        release_claim as kernel_release_claim, reopen_bead as kernel_reopen_bead,
    },
    dag::{
        BeadsGraphState as KernelBeadsGraphState,
        check_edge_would_create_cycle as kernel_check_edge_would_create_cycle,
    },
    paging::compute_page_bounds as kernel_compute_page_bounds,
    types::{
        AgentId as KernelBeadsAgentId, BeadId as KernelBeadId,
        BeadIssueType as KernelBeadIssueType, BeadNode as KernelBeadNode,
        BeadPriority as KernelBeadPriority, BeadRev as KernelBeadRev,
        BeadStatus as KernelBeadStatus, BeadsKernelError, DepEdge as KernelDepEdge,
    },
};
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ContentBlock, FsConstraints, MountMode, ResourceHandleId,
    SchedulingClass, SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Canonical tool identifier advertised by [`BeadsToolExecutor`].
pub const BEADS_TOOL_ID: &str = "beads";

/// Default workspace root handle advertised in static [`ToolDescriptor`] capabilities.
pub const BEADS_WORKSPACE_ROOT_HANDLE: &str = "workspace-root";

/// Relative directory name inside a project workspace storing native Beads SQLite state.
pub const BEADS_DIR_NAME: &str = ".beads";

/// SQLite WAL database filename inside `.beads/`.
pub const BEADS_DATABASE_FILE: &str = "oms-beads.sqlite";

/// Maximum issue results returned per paged `list` / `ready` / `blocked` tool call.
pub const BEADS_LIST_RESULT_CAP: usize = 50;

/// Maximum batch IDs accepted in a single `close` operation.
pub const BEADS_BATCH_ID_CAP: usize = 50;

/// Maximum IDs shown inline in a single non-paged `show` call.
pub const BEADS_SHOW_ID_CAP: usize = 5;

/// Character page size for paged `show(field, offset)`, `memory(key, offset)`, and `dep_tree(id, offset)`.
pub const BEADS_DETAIL_FIELD_CAP: usize = 8_000;

/// Inline preview cap per field in multi-field `show`.
pub const BEADS_DETAIL_PREVIEW_CAP: usize = 1_500;

/// Bounded tool text output cap in characters.
pub const BEADS_TOOL_TEXT_CAP: usize = 64_000;

/// Maximum lines emitted when rendering `dep_tree`.
pub const MAX_DEPENDENCY_TREE_LINES: usize = 200;

const NATIVE_BEADS_SCHEMA_VERSION: i64 = 5;
const MIN_SUPPORTED_BEADS_SCHEMA_VERSION: i64 = 4;
const MAX_TITLE_BYTES: usize = 512;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const MAX_MEMORY_BYTES: usize = 64 * 1024;
const MAX_MEMORY_KEY_BYTES: usize = 255;

/// Dependency edge types that enforce execution blocking and strict DAG acyclicity.
pub const BLOCKING_DEPENDENCY_TYPES: &[&str] = &["blocks", "conditional-blocks", "waits-for"];

/// Errors returned by [`BeadsRepository`].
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
            | BeadsError::InvalidArgument(_) => Self::InvalidArgument(err.to_string()),
            BeadsError::Sqlite(_) | BeadsError::Json(_) | BeadsError::Io(_) => {
                Self::Internal(err.to_string())
            }
        }
    }
}

/// Issue classification faithful to upstream `beads.ts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BeadsIssueType {
    Bug,
    Feature,
    Task,
    Epic,
    Chore,
}

impl BeadsIssueType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bug => "bug",
            Self::Feature => "feature",
            Self::Task => "task",
            Self::Epic => "epic",
            Self::Chore => "chore",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, BeadsError> {
        match raw.trim() {
            "bug" => Ok(Self::Bug),
            "feature" => Ok(Self::Feature),
            "task" => Ok(Self::Task),
            "epic" => Ok(Self::Epic),
            "chore" => Ok(Self::Chore),
            other => Err(BeadsError::InvalidArgument(format!(
                "invalid issue_type `{other}` (expected bug, feature, task, epic, or chore)"
            ))),
        }
    }
}

/// Lifecycle status of a Beads issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BeadsIssueStatus {
    Open,
    InProgress,
    Closed,
    Deferred,
}

impl BeadsIssueStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::InProgress => "in_progress",
            Self::Closed => "closed",
            Self::Deferred => "deferred",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, BeadsError> {
        match raw.trim() {
            "open" => Ok(Self::Open),
            "in_progress" => Ok(Self::InProgress),
            "closed" => Ok(Self::Closed),
            "deferred" => Ok(Self::Deferred),
            other => Err(BeadsError::InvalidArgument(format!(
                "invalid status `{other}` (expected open, in_progress, closed, or deferred)"
            ))),
        }
    }
}

/// Directed dependency link (`issue_id` depends on `depends_on_id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeadsDependency {
    pub issue_id: String,
    pub depends_on_id: String,
    #[serde(rename = "type")]
    pub dep_type: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
}

/// Summary of an unclosed blocking issue attached to `BeadsIssue::blocked_by`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeadsBlockerSummary {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

fn default_issue_rev() -> u64 {
    1
}

/// Hydrated Beads issue record faithful to upstream `BeadsIssue`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeadsIssue {
    pub id: String,
    #[serde(default = "default_issue_rev")]
    pub rev: u64,
    pub title: String,
    pub status: BeadsIssueStatus,
    pub priority: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_priority: Option<u8>,
    pub issue_type: BeadsIssueType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<BeadsDependency>,
    pub dependency_count: usize,
    pub dependent_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_by: Vec<BeadsBlockerSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub design: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acceptance_criteria: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    pub updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<String>,
}

/// Persistent project memory entry stored in Beads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeadsMemory {
    pub key: String,
    pub value: String,
    pub created_at: String,
    pub updated_at: String,
}

/// Aggregate repository health & frontier counters returned by `stats`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeadsStats {
    pub total: usize,
    pub open: usize,
    #[serde(rename = "inProgress")]
    pub in_progress: usize,
    pub closed: usize,
    pub deferred: usize,
    pub ready: usize,
    pub blocked: usize,
    pub dependencies: usize,
    pub memories: usize,
    pub cycles: usize,
}

/// Character-paged text slice returned by paged `show`, `memory`, or `dep_tree`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PagedText {
    pub label: String,
    pub slice: String,
    pub rendered: String,
    pub offset: usize,
    pub end_offset: usize,
    pub total_chars: usize,
    pub next_offset: Option<usize>,
}

/// Issue field names selectable in paged `show(id, field, offset)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BeadsShowField {
    Description,
    Design,
    AcceptanceCriteria,
    Notes,
    CloseReason,
}

impl BeadsShowField {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Description => "description",
            Self::Design => "design",
            Self::AcceptanceCriteria => "acceptance_criteria",
            Self::Notes => "notes",
            Self::CloseReason => "close_reason",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, BeadsError> {
        match raw.trim() {
            "description" => Ok(Self::Description),
            "design" => Ok(Self::Design),
            "acceptance_criteria" | "acceptance" => Ok(Self::AcceptanceCriteria),
            "notes" => Ok(Self::Notes),
            "close_reason" => Ok(Self::CloseReason),
            other => Err(BeadsError::InvalidArgument(format!(
                "invalid show field `{other}` (expected description, design, acceptance_criteria, notes, or close_reason)"
            ))),
        }
    }
}

/// Input parameters for `BeadsRepository::create`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateIssueInput {
    pub title: String,
    pub description: Option<String>,
    pub issue_type: Option<BeadsIssueType>,
    pub priority: Option<u8>,
    pub parent: Option<String>,
    #[serde(default)]
    pub deps: Vec<String>,
    pub design: Option<String>,
    pub acceptance: Option<String>,
    pub actor: String,
}

impl CreateIssueInput {
    /// Construct a minimal task creation request with `title` and `actor`.
    pub fn new(title: impl Into<String>, actor: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            description: None,
            issue_type: None,
            priority: None,
            parent: None,
            deps: Vec::new(),
            design: None,
            acceptance: None,
            actor: actor.into(),
        }
    }
}

/// Input parameters for `BeadsRepository::update`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateIssueInput {
    pub id: String,
    pub claim: Option<bool>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub notes: Option<String>,
    pub design: Option<String>,
    pub acceptance: Option<String>,
    pub priority: Option<u8>,
    pub status: Option<BeadsIssueStatus>,
    #[serde(default)]
    pub expected_rev: Option<u64>,
    pub actor: String,
}

const BEADS_DDL: &str = r"
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS issues (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    rev INTEGER NOT NULL DEFAULT 1,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    design TEXT NOT NULL DEFAULT '',
    acceptance_criteria TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN ('open', 'in_progress', 'closed', 'deferred')),
    priority INTEGER NOT NULL CHECK (priority BETWEEN 0 AND 4),
    issue_type TEXT NOT NULL CHECK (issue_type IN ('bug', 'feature', 'task', 'epic', 'chore')),
    assignee TEXT NOT NULL DEFAULT '',
    parent_id TEXT,
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    started_at TEXT,
    closed_at TEXT,
    close_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_issues_status_priority ON issues(status, priority, seq);

CREATE TABLE IF NOT EXISTS dependencies (
    issue_id TEXT NOT NULL REFERENCES issues(id),
    depends_on_id TEXT NOT NULL REFERENCES issues(id),
    type TEXT NOT NULL,
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (issue_id, depends_on_id, type)
);
CREATE INDEX IF NOT EXISTS idx_dependencies_target ON dependencies(depends_on_id, type);

CREATE TABLE IF NOT EXISTS memories (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
";

/// Sanitize a requested issue ID prefix (defaults to `"bd"` when empty/non-alphabetic).
pub fn sanitize_issue_prefix(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in lower.chars() {
        if out.is_empty() {
            if ch.is_ascii_lowercase() {
                out.push(ch);
            }
        } else if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 32 {
            break;
        }
    }
    let trimmed = out.trim_matches(|ch| ch == '-' || ch == '_');
    if trimmed.is_empty() {
        "bd".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn now_iso_timestamp() -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(0));
    format_unix_ms_iso(millis)
}

/// Pure-Rust RFC-3339 UTC millisecond formatter (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
#[expect(
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "u64 / 1000 fits i64; day-of-era is in 0..146097 and year-of-era in 0..400"
)]
fn format_unix_ms_iso(unix_ms: u64) -> String {
    let secs = (unix_ms / 1000) as i64;
    let millis = unix_ms % 1000;
    let days = secs.div_euclid(86_400);
    let rem_secs = secs.rem_euclid(86_400);
    let hour = rem_secs / 3600;
    let minute = (rem_secs % 3600) / 60;
    let second = rem_secs % 60;

    // Howard Hinnant civil_from_days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

fn is_blocking_dep_type(dep_type: &str) -> bool {
    BLOCKING_DEPENDENCY_TYPES.contains(&dep_type)
}

fn validate_dep_type(raw: &str) -> Result<String, BeadsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 32
        || !trimmed
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_lowercase())
        || !trimmed
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
    {
        return Err(BeadsError::InvalidArgument(format!(
            "invalid dependency type `{raw}`"
        )));
    }
    Ok(trimmed.to_owned())
}

fn parse_dependency_spec(raw: &str) -> Result<(String, String), BeadsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BeadsError::InvalidArgument(
            "dependency reference must not be empty".into(),
        ));
    }
    if let Some((dep_type, target_id)) = trimmed.split_once(':') {
        let dt = validate_dep_type(dep_type)?;
        let tid = target_id.trim();
        if tid.is_empty() {
            return Err(BeadsError::InvalidArgument(format!(
                "dependency `{trimmed}` has empty target issue id"
            )));
        }
        Ok((dt, tid.to_owned()))
    } else {
        Ok(("blocks".to_owned(), trimmed.to_owned()))
    }
}

/// Thread-safe SQLite WAL native [`BeadsRepository`].
#[derive(Clone)]
pub struct BeadsRepository {
    root: PathBuf,
    beads_dir: PathBuf,
    db_path: PathBuf,
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for BeadsRepository {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BeadsRepository")
            .field("root", &self.root)
            .field("db_path", &self.db_path)
            .finish_non_exhaustive()
    }
}

impl BeadsRepository {
    /// Initialize (or open if already initialized) a native [`BeadsRepository`] at `workspace_root`.
    pub fn initialize(
        workspace_root: impl Into<PathBuf>,
        prefix: Option<&str>,
    ) -> Result<Self, BeadsError> {
        let root = workspace_root.into();
        let beads_dir = root.join(BEADS_DIR_NAME);
        fs::create_dir_all(&beads_dir)?;
        let gitignore_path = beads_dir.join(".gitignore");
        if !gitignore_path.exists() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the .gitignore is a convenience; initialization does not depend on it"
            )]
            let _ = fs::write(&gitignore_path, "oms-beads.sqlite*\n");
        }
        let db_path = beads_dir.join(BEADS_DATABASE_FILE);
        let derived_prefix = match prefix {
            Some(requested) => sanitize_issue_prefix(requested),
            None => "bd".to_owned(),
        };

        let mut conn = open_sqlite_wal(&db_path)?;
        {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let version: i64 = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
            if version > NATIVE_BEADS_SCHEMA_VERSION {
                return Err(BeadsError::InvalidArgument(format!(
                    "Beads schema v{version} is newer than supported v{NATIVE_BEADS_SCHEMA_VERSION}"
                )));
            }
            tx.execute_batch(BEADS_DDL)?;
            ensure_issues_rev_column(&tx)?;
            if prefix.is_some() {
                tx.execute(
                    "INSERT INTO meta (key, value) VALUES ('issue_prefix', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![derived_prefix],
                )?;
            } else {
                tx.execute(
                    "INSERT OR IGNORE INTO meta (key, value) VALUES ('issue_prefix', ?1)",
                    params![derived_prefix],
                )?;
            }
            tx.execute(
                "INSERT OR IGNORE INTO meta (key, value) VALUES ('next_issue_seq', '1')",
                [],
            )?;
            tx.execute_batch(&format!(
                "PRAGMA user_version = {NATIVE_BEADS_SCHEMA_VERSION};"
            ))?;
            tx.commit()?;
        }

        Ok(Self {
            root,
            beads_dir,
            db_path,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Open an already-initialized [`BeadsRepository`] at `workspace_root`, failing closed
    /// with [`BeadsError::NotInitialized`] if `.beads/oms-beads.sqlite` does not yet exist.
    pub fn open(workspace_root: impl Into<PathBuf>) -> Result<Self, BeadsError> {
        let root = workspace_root.into();
        let beads_dir = root.join(BEADS_DIR_NAME);
        let db_path = beads_dir.join(BEADS_DATABASE_FILE);
        if !db_path.is_file() {
            return Err(BeadsError::NotInitialized(root));
        }
        let mut conn = open_sqlite_wal(&db_path)?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if !(MIN_SUPPORTED_BEADS_SCHEMA_VERSION..=NATIVE_BEADS_SCHEMA_VERSION).contains(&version) {
            return Err(BeadsError::NotInitialized(root));
        }
        if version < NATIVE_BEADS_SCHEMA_VERSION || !has_issues_rev_column(&conn)? {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            ensure_issues_rev_column(&tx)?;
            tx.execute_batch(&format!(
                "PRAGMA user_version = {NATIVE_BEADS_SCHEMA_VERSION};"
            ))?;
            tx.commit()?;
        }
        Ok(Self {
            root,
            beads_dir,
            db_path,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Project workspace root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `.beads` metadata directory path.
    pub fn beads_dir(&self) -> &Path {
        &self.beads_dir
    }

    /// SQLite WAL database path.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Configured issue ID prefix (e.g. `"bd"`).
    pub fn prefix(&self) -> Result<String, BeadsError> {
        let guard = self.lock_conn()?;
        let stored: Option<String> = guard
            .query_row(
                "SELECT value FROM meta WHERE key = 'issue_prefix'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        Ok(stored.unwrap_or_else(|| "bd".to_owned()))
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, BeadsError> {
        self.conn
            .lock()
            .map_err(|_| BeadsError::InvalidArgument("beads sqlite mutex poisoned".into()))
    }

    /// `create`: Create a new Beads issue (`bug | feature | task | epic | chore`, `priority: 0..=4`)
    /// with optional `parent` and blocking `deps` inside `BEGIN IMMEDIATE`, enforcing strict DAG acyclicity.
    pub fn create(&self, input: CreateIssueInput) -> Result<BeadsIssue, BeadsError> {
        let title = input.title.trim().to_owned();
        if title.is_empty() {
            return Err(BeadsError::InvalidArgument(
                "issue title must not be empty".into(),
            ));
        }
        if title.len() > MAX_TITLE_BYTES {
            return Err(BeadsError::InvalidArgument(format!(
                "issue title exceeds {MAX_TITLE_BYTES} byte limit"
            )));
        }
        let actor = input.actor.trim().to_owned();
        if actor.is_empty() {
            return Err(BeadsError::InvalidArgument(
                "issue actor must not be empty".into(),
            ));
        }
        let priority = input.priority.unwrap_or(2);
        KernelBeadPriority::new_checked(priority).map_err(|_| {
            BeadsError::InvalidArgument(format!("issue priority must be in 0..=4, got {priority}"))
        })?;
        let issue_type = input.issue_type.unwrap_or(BeadsIssueType::Task);
        let description = input.description.unwrap_or_default();
        let design = input.design.unwrap_or_default();
        let acceptance = input.acceptance.unwrap_or_default();
        for (label, text) in [
            ("description", &description),
            ("design", &design),
            ("acceptance", &acceptance),
        ] {
            if text.len() > MAX_BODY_BYTES {
                return Err(BeadsError::InvalidArgument(format!(
                    "{label} exceeds {MAX_BODY_BYTES} byte limit"
                )));
            }
        }

        let mut guard = self.lock_conn()?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let parent_id = match input
            .parent
            .as_deref()
            .map(str::trim)
            .filter(|parent| !parent.is_empty())
        {
            Some(parent) => {
                require_issue_exists(&tx, parent)?;
                Some(parent.to_owned())
            }
            None => None,
        };

        let issue_id = allocate_next_issue_id(&tx)?;
        let now = now_iso_timestamp();

        tx.execute(
            "INSERT INTO issues (
                id, rev, title, description, design, acceptance_criteria, notes,
                status, priority, issue_type, assignee, parent_id,
                created_at, created_by, updated_at, started_at, closed_at, close_reason
             ) VALUES (
                ?1, 1, ?2, ?3, ?4, ?5, '',
                'open', ?6, ?7, '', ?8,
                ?9, ?10, ?9, NULL, NULL, ''
             )",
            params![
                issue_id,
                title,
                description,
                design,
                acceptance,
                i64::from(priority),
                issue_type.as_str(),
                parent_id,
                now,
                actor,
            ],
        )?;

        if let Some(ref pid) = parent_id {
            insert_dependency_in_tx(&tx, &issue_id, pid, "parent-child", &actor, &now, false)?;
        }

        for raw_dep in &input.deps {
            let (dep_type, blocker_id) = parse_dependency_spec(raw_dep)?;
            require_issue_exists(&tx, &blocker_id)?;
            insert_dependency_in_tx(&tx, &issue_id, &blocker_id, &dep_type, &actor, &now, true)?;
        }

        let hydrated = hydrate_issue_from_conn(&tx, &issue_id)?;
        tx.commit()?;
        Ok(hydrated)
    }

    /// `update`: Modify fields and/or atomically claim (`claim = Some(true)`) an issue
    /// inside `BEGIN IMMEDIATE`.
    ///
    /// When `claim == Some(true)`, sets `assignee = actor` and `status = "in_progress"` ONLY if
    /// the issue is currently unassigned or already assigned to `actor`. Any concurrent claim
    /// by another actor is rejected fail-closed with [`BeadsError::AlreadyClaimed`].
    #[expect(
        clippy::needless_pass_by_value,
        reason = "public signature used by callers that hand over the input"
    )]
    pub fn update(&self, input: UpdateIssueInput) -> Result<BeadsIssue, BeadsError> {
        let id = input.id.trim().to_owned();
        if id.is_empty() {
            return Err(BeadsError::InvalidArgument(
                "update requires non-empty `id`".into(),
            ));
        }

        let has_change = input.claim.is_some()
            || input.title.is_some()
            || input.description.is_some()
            || input.notes.is_some()
            || input.design.is_some()
            || input.acceptance.is_some()
            || input.priority.is_some()
            || input.status.is_some();
        if !has_change {
            return Err(BeadsError::InvalidArgument(
                "update requires at least one field change or `claim`".into(),
            ));
        }

        if let Some(requested_priority) = input.priority {
            KernelBeadPriority::new_checked(requested_priority).map_err(|_| {
                BeadsError::InvalidArgument(format!(
                    "issue priority must be in 0..=4, got {requested_priority}"
                ))
            })?;
        }

        let mut guard = self.lock_conn()?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let (
            seq_i64,
            cur_status_raw,
            cur_priority_i64,
            cur_issue_type_raw,
            cur_assignee,
            cur_started_at,
            cur_closed_at,
            cur_rev_i64,
        ): (i64, String, i64, String, String, Option<String>, Option<String>, i64) = tx
            .query_row(
                "SELECT seq, status, priority, issue_type, assignee, started_at, closed_at, rev FROM issues WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| BeadsError::IssueNotFound(id.clone()))?;

        let seq = u64::try_from(seq_i64).unwrap_or(0);
        let cur_status = BeadsIssueStatus::parse(&cur_status_raw)?;
        let cur_priority = u8::try_from(cur_priority_i64).unwrap_or(2);
        let cur_issue_type = BeadsIssueType::parse(&cur_issue_type_raw)?;
        let cur_rev = u64::try_from(cur_rev_i64).unwrap_or(1);
        let cas_expected_rev = input.expected_rev.unwrap_or(cur_rev);
        let expected_rev = KernelBeadRev::new(cas_expected_rev);
        let actor = input.actor.trim();

        let now = now_iso_timestamp();
        let mut next_status = cur_status;
        let mut next_assignee = cur_assignee.clone();
        let mut next_started_at = cur_started_at;
        let mut next_closed_at = cur_closed_at;
        let next_rev: u64;

        match input.claim {
            Some(true) => {
                if actor.is_empty() {
                    return Err(BeadsError::InvalidArgument(
                        "atomic claim requires non-empty `actor`".into(),
                    ));
                }
                if cur_status == BeadsIssueStatus::Deferred {
                    if cas_expected_rev != cur_rev {
                        return Err(BeadsError::StaleRevision {
                            id,
                            expected: cas_expected_rev,
                            actual: cur_rev,
                        });
                    }
                    return Err(BeadsError::InvalidClaimState {
                        id,
                        status: cur_status_raw,
                    });
                }
                let mut node = build_kernel_bead_node(
                    seq,
                    cur_rev,
                    cur_issue_type,
                    cur_status,
                    cur_priority,
                    &cur_assignee,
                )?;
                let bumped =
                    kernel_atomic_claim_bead(&mut node, beads_agent_id(actor), expected_rev)
                        .map_err(|kerr| {
                            map_claim_kernel_error(
                                kerr,
                                &id,
                                &cur_status_raw,
                                &cur_assignee,
                                cas_expected_rev,
                                cur_rev,
                            )
                        })?;
                if cur_status == BeadsIssueStatus::InProgress && cur_assignee.is_empty() {
                    return Err(BeadsError::AlreadyClaimed {
                        id,
                        holder: "<unknown>".to_owned(),
                    });
                }
                if !cur_assignee.is_empty() && cur_assignee != actor {
                    return Err(BeadsError::AlreadyClaimed {
                        id,
                        holder: cur_assignee,
                    });
                }
                next_status = BeadsIssueStatus::InProgress;
                actor.clone_into(&mut next_assignee);
                if next_started_at.is_none() {
                    next_started_at = Some(now.clone());
                }
                next_rev = bumped.as_u64();
            }
            Some(false) => {
                if cur_status == BeadsIssueStatus::Deferred {
                    if cas_expected_rev != cur_rev {
                        return Err(BeadsError::StaleRevision {
                            id,
                            expected: cas_expected_rev,
                            actual: cur_rev,
                        });
                    }
                    return Err(BeadsError::InvalidClaimState {
                        id,
                        status: cur_status_raw,
                    });
                }
                let mut node = build_kernel_bead_node(
                    seq,
                    cur_rev,
                    cur_issue_type,
                    cur_status,
                    cur_priority,
                    &cur_assignee,
                )?;
                let bumped = kernel_release_claim(&mut node, beads_agent_id(actor), expected_rev)
                    .map_err(|kerr| match kerr {
                    BeadsKernelError::NotClaimHolder
                        if cur_assignee.is_empty() && cur_status == BeadsIssueStatus::Open =>
                    {
                        BeadsError::InvalidClaimState {
                            id: id.clone(),
                            status: cur_status_raw.clone(),
                        }
                    }
                    other => map_claim_kernel_error(
                        other,
                        &id,
                        &cur_status_raw,
                        &cur_assignee,
                        cas_expected_rev,
                        cur_rev,
                    ),
                })?;
                if actor.is_empty() || cur_assignee != actor {
                    return Err(BeadsError::AlreadyClaimed {
                        id,
                        holder: if cur_assignee.is_empty() {
                            "<unknown>".to_owned()
                        } else {
                            cur_assignee
                        },
                    });
                }
                next_status = BeadsIssueStatus::Open;
                next_assignee.clear();
                next_rev = bumped.as_u64();
            }
            None => {
                if let Some(requested_status) = input.status {
                    // Prevent foreign-actor claim hijacking on an `in_progress` bead held by another assignee,
                    // while letting stale caller `expected_rev` fail closed via the Verus kernel first!
                    if cur_status == BeadsIssueStatus::InProgress {
                        if !cur_assignee.is_empty() && (actor.is_empty() || cur_assignee != actor) {
                            if cas_expected_rev != cur_rev {
                                let mut node = build_kernel_bead_node(
                                    seq,
                                    cur_rev,
                                    cur_issue_type,
                                    cur_status,
                                    cur_priority,
                                    &cur_assignee,
                                )?;
                                let outcome = match requested_status {
                                    BeadsIssueStatus::Closed => {
                                        kernel_close_bead(&mut node, expected_rev)
                                    }
                                    _ => kernel_release_claim(
                                        &mut node,
                                        beads_agent_id(actor),
                                        expected_rev,
                                    ),
                                };
                                let Err(kerr) = outcome else {
                                    return Err(BeadsError::StaleRevision {
                                        id,
                                        expected: cas_expected_rev,
                                        actual: cur_rev,
                                    });
                                };
                                return Err(map_claim_kernel_error(
                                    kerr,
                                    &id,
                                    &cur_status_raw,
                                    &cur_assignee,
                                    cas_expected_rev,
                                    cur_rev,
                                ));
                            }
                            if requested_status == BeadsIssueStatus::Open {
                                // Drive Verus-verified `release_claim` so non-holder fails closed.
                                let mut node = build_kernel_bead_node(
                                    seq,
                                    cur_rev,
                                    cur_issue_type,
                                    cur_status,
                                    cur_priority,
                                    &cur_assignee,
                                )?;
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "the claim is rejected below whatever the kernel returns"
                                )]
                                let _ = kernel_release_claim(
                                    &mut node,
                                    beads_agent_id(actor),
                                    expected_rev,
                                );
                            }
                            return Err(BeadsError::AlreadyClaimed {
                                id,
                                holder: cur_assignee,
                            });
                        }
                        if cur_assignee.is_empty()
                            && requested_status != BeadsIssueStatus::InProgress
                        {
                            if cas_expected_rev != cur_rev {
                                return Err(BeadsError::StaleRevision {
                                    id,
                                    expected: cas_expected_rev,
                                    actual: cur_rev,
                                });
                            }
                            return Err(BeadsError::AlreadyClaimed {
                                id,
                                holder: "<unknown>".to_owned(),
                            });
                        }
                    }

                    match (cur_status, requested_status) {
                        (BeadsIssueStatus::InProgress, BeadsIssueStatus::Open) => {
                            let mut node = build_kernel_bead_node(
                                seq,
                                cur_rev,
                                cur_issue_type,
                                cur_status,
                                cur_priority,
                                &cur_assignee,
                            )?;
                            let bumped = kernel_release_claim(
                                &mut node,
                                beads_agent_id(actor),
                                expected_rev,
                            )
                            .map_err(|kerr| {
                                map_claim_kernel_error(
                                    kerr,
                                    &id,
                                    &cur_status_raw,
                                    &cur_assignee,
                                    cas_expected_rev,
                                    cur_rev,
                                )
                            })?;
                            next_status = BeadsIssueStatus::Open;
                            next_assignee.clear();
                            next_rev = bumped.as_u64();
                        }
                        (BeadsIssueStatus::Closed, BeadsIssueStatus::Open) => {
                            let mut node = build_kernel_bead_node(
                                seq,
                                cur_rev,
                                cur_issue_type,
                                cur_status,
                                cur_priority,
                                &cur_assignee,
                            )?;
                            let bumped =
                                kernel_reopen_bead(&mut node, expected_rev).map_err(|kerr| {
                                    map_claim_kernel_error(
                                        kerr,
                                        &id,
                                        &cur_status_raw,
                                        &cur_assignee,
                                        cas_expected_rev,
                                        cur_rev,
                                    )
                                })?;
                            next_status = BeadsIssueStatus::Open;
                            next_assignee.clear();
                            next_closed_at = None;
                            next_rev = bumped.as_u64();
                        }
                        (
                            BeadsIssueStatus::Open
                            | BeadsIssueStatus::InProgress
                            | BeadsIssueStatus::Closed,
                            BeadsIssueStatus::Closed,
                        ) => {
                            let mut node = build_kernel_bead_node(
                                seq,
                                cur_rev,
                                cur_issue_type,
                                cur_status,
                                cur_priority,
                                &cur_assignee,
                            )?;
                            let bumped =
                                kernel_close_bead(&mut node, expected_rev).map_err(|kerr| {
                                    map_claim_kernel_error(
                                        kerr,
                                        &id,
                                        &cur_status_raw,
                                        &cur_assignee,
                                        cas_expected_rev,
                                        cur_rev,
                                    )
                                })?;
                            next_status = BeadsIssueStatus::Closed;
                            next_assignee.clear();
                            next_closed_at = Some(now.clone());
                            next_rev = bumped.as_u64();
                        }
                        (BeadsIssueStatus::Open, BeadsIssueStatus::InProgress) => {
                            if actor.is_empty() {
                                return Err(BeadsError::InvalidArgument(
                                    "transitioning to `in_progress` requires non-empty `actor`"
                                        .into(),
                                ));
                            }
                            let mut node = build_kernel_bead_node(
                                seq,
                                cur_rev,
                                cur_issue_type,
                                cur_status,
                                cur_priority,
                                &cur_assignee,
                            )?;
                            let bumped = kernel_atomic_claim_bead(
                                &mut node,
                                beads_agent_id(actor),
                                expected_rev,
                            )
                            .map_err(|kerr| {
                                map_claim_kernel_error(
                                    kerr,
                                    &id,
                                    &cur_status_raw,
                                    &cur_assignee,
                                    cas_expected_rev,
                                    cur_rev,
                                )
                            })?;
                            if !cur_assignee.is_empty() && cur_assignee != actor {
                                return Err(BeadsError::AlreadyClaimed {
                                    id,
                                    holder: cur_assignee,
                                });
                            }
                            next_status = BeadsIssueStatus::InProgress;
                            actor.clone_into(&mut next_assignee);
                            if next_started_at.is_none() {
                                next_started_at = Some(now.clone());
                            }
                            next_rev = bumped.as_u64();
                        }
                        (BeadsIssueStatus::Closed, BeadsIssueStatus::InProgress) => {
                            let mut node = build_kernel_bead_node(
                                seq,
                                cur_rev,
                                cur_issue_type,
                                cur_status,
                                cur_priority,
                                &cur_assignee,
                            )?;
                            let Err(err) = kernel_atomic_claim_bead(
                                &mut node,
                                beads_agent_id(actor),
                                expected_rev,
                            ) else {
                                return Err(BeadsError::InvalidClaimState {
                                    id,
                                    status: cur_status_raw,
                                });
                            };
                            return Err(map_claim_kernel_error(
                                err,
                                &id,
                                &cur_status_raw,
                                &cur_assignee,
                                cas_expected_rev,
                                cur_rev,
                            ));
                        }
                        (_, target) => {
                            if cas_expected_rev != cur_rev {
                                return Err(BeadsError::StaleRevision {
                                    id,
                                    expected: cas_expected_rev,
                                    actual: cur_rev,
                                });
                            }
                            let bumped = expected_rev.checked_next().map_err(|_| {
                                BeadsError::InvalidArgument(
                                    "issue revision counter overflow".into(),
                                )
                            })?;
                            next_status = target;
                            if matches!(
                                target,
                                BeadsIssueStatus::Deferred | BeadsIssueStatus::Closed
                            ) {
                                next_assignee.clear();
                            }
                            if target == BeadsIssueStatus::Closed {
                                next_closed_at = Some(now.clone());
                            } else if cur_status == BeadsIssueStatus::Closed {
                                next_closed_at = None;
                            }
                            next_rev = bumped.as_u64();
                        }
                    }
                } else {
                    if cas_expected_rev != cur_rev {
                        return Err(BeadsError::StaleRevision {
                            id,
                            expected: cas_expected_rev,
                            actual: cur_rev,
                        });
                    }
                    let bumped = expected_rev.checked_next().map_err(|_| {
                        BeadsError::InvalidArgument("issue revision counter overflow".into())
                    })?;
                    next_rev = bumped.as_u64();
                }
            }
        }

        let clean_title = match input.title.as_deref() {
            Some(raw_title) => {
                let trimmed = raw_title.trim();
                if trimmed.is_empty() || trimmed.len() > MAX_TITLE_BYTES {
                    return Err(BeadsError::InvalidArgument(
                        "issue title must be non-empty and <= 512 bytes".into(),
                    ));
                }
                Some(trimmed)
            }
            None => None,
        };
        if let Some(ref desc) = input.description {
            if desc.len() > MAX_BODY_BYTES {
                return Err(BeadsError::InvalidArgument(
                    "description exceeds max length".into(),
                ));
            }
        }
        if let Some(ref notes) = input.notes {
            if notes.len() > MAX_BODY_BYTES {
                return Err(BeadsError::InvalidArgument(
                    "notes exceeds max length".into(),
                ));
            }
        }
        if let Some(ref design) = input.design {
            if design.len() > MAX_BODY_BYTES {
                return Err(BeadsError::InvalidArgument(
                    "design exceeds max length".into(),
                ));
            }
        }
        if let Some(ref acceptance) = input.acceptance {
            if acceptance.len() > MAX_BODY_BYTES {
                return Err(BeadsError::InvalidArgument(
                    "acceptance exceeds max length".into(),
                ));
            }
        }

        let next_rev_i64 = i64::try_from(next_rev)
            .map_err(|_| BeadsError::InvalidArgument("issue revision counter overflow".into()))?;
        let rows_affected = tx.execute(
            "UPDATE issues
             SET title = COALESCE(?1, title),
                 description = COALESCE(?2, description),
                 notes = COALESCE(?3, notes),
                 design = COALESCE(?4, design),
                 acceptance_criteria = COALESCE(?5, acceptance_criteria),
                 priority = COALESCE(?6, priority),
                 status = ?7,
                 assignee = ?8,
                 started_at = ?9,
                 closed_at = ?10,
                 updated_at = ?11,
                 rev = ?12
             WHERE id = ?13 AND rev = ?14",
            params![
                clean_title,
                input.description.as_deref(),
                input.notes.as_deref(),
                input.design.as_deref(),
                input.acceptance.as_deref(),
                input.priority.map(i64::from),
                next_status.as_str(),
                next_assignee,
                next_started_at,
                next_closed_at,
                now,
                next_rev_i64,
                id,
                cur_rev_i64,
            ],
        )?;
        if rows_affected != 1 {
            return Err(BeadsError::StaleRevision {
                id,
                expected: cas_expected_rev,
                actual: cur_rev,
            });
        }

        let updated = hydrate_issue_from_conn(&tx, &id)?;
        tx.commit()?;
        Ok(updated)
    }

    /// `close`: Close a single issue or batch of issues with an optional `reason`
    /// inside `BEGIN IMMEDIATE`, driven by Verus-verified `oms_beads_kernel::claim::close_bead`.
    pub fn close(
        &self,
        ids: &[String],
        reason: Option<&str>,
    ) -> Result<Vec<BeadsIssue>, BeadsError> {
        let mut unique_ids = Vec::new();
        for raw in ids {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !unique_ids.iter().any(|x| x == trimmed) {
                unique_ids.push(trimmed.to_owned());
            }
        }
        if unique_ids.is_empty() {
            return Err(BeadsError::InvalidArgument(
                "close requires at least one issue id".into(),
            ));
        }
        if unique_ids.len() > BEADS_BATCH_ID_CAP {
            return Err(BeadsError::InvalidArgument(format!(
                "at most {BEADS_BATCH_ID_CAP} issue ids may be closed at once"
            )));
        }
        let close_reason = reason.unwrap_or("").trim();
        if close_reason.len() > MAX_BODY_BYTES {
            return Err(BeadsError::InvalidArgument(
                "close reason exceeds maximum body size".into(),
            ));
        }

        let mut guard = self.lock_conn()?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = now_iso_timestamp();

        let mut pending_updates = Vec::with_capacity(unique_ids.len());
        for id in &unique_ids {
            let (seq_i64, status_raw, priority_i64, issue_type_raw, assignee, rev_i64): (
                i64,
                String,
                i64,
                String,
                String,
                i64,
            ) = tx
                .query_row(
                    "SELECT seq, status, priority, issue_type, assignee, rev FROM issues WHERE id = ?1",
                    params![id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?)),
                )
                .optional()?
                .ok_or_else(|| BeadsError::IssueNotFound(id.clone()))?;

            let cur_status = BeadsIssueStatus::parse(&status_raw)?;
            let cur_issue_type = BeadsIssueType::parse(&issue_type_raw)?;
            let cur_priority = u8::try_from(priority_i64).unwrap_or(2);
            let cur_rev = u64::try_from(rev_i64).unwrap_or(1);
            let mut node = build_kernel_bead_node(
                u64::try_from(seq_i64).unwrap_or(0),
                cur_rev,
                cur_issue_type,
                cur_status,
                cur_priority,
                &assignee,
            )?;
            let bumped =
                kernel_close_bead(&mut node, KernelBeadRev::new(cur_rev)).map_err(|kerr| {
                    map_claim_kernel_error(kerr, id, &status_raw, &assignee, cur_rev, cur_rev)
                })?;
            let next_rev_i64 = i64::try_from(bumped.as_u64()).map_err(|_| {
                BeadsError::InvalidArgument("issue revision counter overflow".into())
            })?;
            pending_updates.push((id.clone(), rev_i64, cur_rev, next_rev_i64));
        }

        for (id, cur_rev_i64, cur_rev, next_rev_i64) in &pending_updates {
            let rows_affected = tx.execute(
                "UPDATE issues SET status = 'closed', assignee = '', closed_at = ?1, close_reason = ?2, updated_at = ?1, rev = ?3 WHERE id = ?4 AND rev = ?5",
                params![now, close_reason, next_rev_i64, id, cur_rev_i64],
            )?;
            if rows_affected != 1 {
                return Err(BeadsError::StaleRevision {
                    id: id.clone(),
                    expected: *cur_rev,
                    actual: *cur_rev,
                });
            }
        }
        let mut out = Vec::with_capacity(unique_ids.len());
        for id in &unique_ids {
            out.push(hydrate_issue_from_conn(&tx, id)?);
        }
        tx.commit()?;
        Ok(out)
    }

    /// `show`: Hydrate one or more issues by ID.
    pub fn show(&self, ids: &[String]) -> Result<Vec<BeadsIssue>, BeadsError> {
        if ids.is_empty() {
            return Err(BeadsError::InvalidArgument(
                "show requires at least one issue id".into(),
            ));
        }
        let guard = self.lock_conn()?;
        let mut out = Vec::with_capacity(ids.len());
        for raw in ids {
            let trimmed = raw.trim();
            out.push(hydrate_issue_from_conn(&guard, trimmed)?);
        }
        Ok(out)
    }

    /// `show_field_paged`: Read a specific long text field of `id` paged by character `offset`.
    pub fn show_field_paged(
        &self,
        id: &str,
        field: BeadsShowField,
        offset: usize,
    ) -> Result<(BeadsIssue, PagedText), BeadsError> {
        let guard = self.lock_conn()?;
        let issue = hydrate_issue_from_conn(&guard, id.trim())?;
        let raw_val = match field {
            BeadsShowField::Description => issue.description.as_deref().unwrap_or(""),
            BeadsShowField::Design => issue.design.as_deref().unwrap_or(""),
            BeadsShowField::AcceptanceCriteria => {
                issue.acceptance_criteria.as_deref().unwrap_or("")
            }
            BeadsShowField::Notes => issue.notes.as_deref().unwrap_or(""),
            BeadsShowField::CloseReason => issue.close_reason.as_deref().unwrap_or(""),
        };
        let paged = page_characters(
            &format!("{} {}", issue.id, field.as_str()),
            raw_val,
            offset,
            BEADS_DETAIL_FIELD_CAP,
        )?;
        Ok((issue, paged))
    }

    /// `list`: List issues ordered by `(priority ASC, seq ASC, id ASC)`, optionally filtered by `status`.
    pub fn list(
        &self,
        status: Option<BeadsIssueStatus>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<BeadsIssue>, BeadsError> {
        let guard = self.lock_conn()?;
        let ids: Vec<String> = if let Some(st) = status {
            let mut stmt = guard.prepare(
                "SELECT id FROM issues WHERE status = ?1 ORDER BY priority ASC, seq ASC, id ASC LIMIT ?2 OFFSET ?3",
            )?;
            let rows = stmt
                .query_map(
                    params![
                        st.as_str(),
                        i64::try_from(limit).unwrap_or(50),
                        i64::try_from(offset).unwrap_or(0),
                    ],
                    |row| row.get(0),
                )?
                .collect::<Result<Vec<String>, _>>()?;
            rows
        } else {
            let mut stmt = guard.prepare(
                "SELECT id FROM issues ORDER BY priority ASC, seq ASC, id ASC LIMIT ?1 OFFSET ?2",
            )?;
            let rows = stmt
                .query_map(
                    params![
                        i64::try_from(limit).unwrap_or(50),
                        i64::try_from(offset).unwrap_or(0),
                    ],
                    |row| row.get(0),
                )?
                .collect::<Result<Vec<String>, _>>()?;
            rows
        };
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(hydrate_issue_from_conn(&guard, &id)?);
        }
        Ok(out)
    }

    /// `ready`: Open issues whose blocking dependencies are ALL `closed`, ordered primarily by
    /// Verus-verified critical-path `effective_priority` (`0..=4`, ascending) via
    /// `oms_beads_kernel::dag::BeadsGraphState::compute_effective_priorities`, with deterministic
    /// tie-breakers `(original priority, created_at, seq, id)`.
    #[expect(
        clippy::indexing_slicing,
        reason = "kernel graph indices match `loaded.rows` one to one, and page bounds lie within the list"
    )]
    pub fn ready(&self, limit: usize, offset: usize) -> Result<Vec<BeadsIssue>, BeadsError> {
        let guard = self.lock_conn()?;
        let loaded = load_beads_graph_state(&guard)?;
        let effective_priorities = loaded.graph.compute_effective_priorities();
        let (ready_indices, _blocked_indices) = loaded.graph.collect_ready_and_blocked();
        let mut verified_ready: Vec<usize> = ready_indices
            .into_iter()
            .filter(|&idx| loaded.graph.is_bead_ready(idx))
            .collect();
        verified_ready.sort_by(|&left, &right| {
            let ra = &loaded.rows[left];
            let rb = &loaded.rows[right];
            effective_priorities[left]
                .0
                .cmp(&effective_priorities[right].0)
                .then_with(|| ra.priority.cmp(&rb.priority))
                .then_with(|| ra.created_at.cmp(&rb.created_at))
                .then_with(|| ra.seq.cmp(&rb.seq))
                .then_with(|| ra.id.cmp(&rb.id))
        });
        let bounds = kernel_compute_page_bounds(verified_ready.len(), offset, limit);
        let mut out = Vec::with_capacity(bounds.page_len());
        for &idx in &verified_ready[bounds.start..bounds.end] {
            let mut issue = hydrate_issue_from_conn(&guard, &loaded.rows[idx].id)?;
            issue.effective_priority = Some(effective_priorities[idx].0);
            out.push(issue);
        }
        Ok(out)
    }

    /// `blocked`: Unclosed issues with `>= 1` unclosed blocking dependency, ordered by `priority 0..=4`,
    /// computed directly via Verus-verified `oms_beads_kernel::dag::BeadsGraphState`.
    #[expect(
        clippy::indexing_slicing,
        reason = "kernel graph indices match `loaded.rows` one to one, and page bounds lie within the list"
    )]
    pub fn blocked(&self, limit: usize, offset: usize) -> Result<Vec<BeadsIssue>, BeadsError> {
        let guard = self.lock_conn()?;
        let loaded = load_beads_graph_state(&guard)?;
        let (_ready_indices, blocked_indices) = loaded.graph.collect_ready_and_blocked();
        let mut verified_blocked: Vec<usize> = blocked_indices
            .into_iter()
            .filter(|&idx| loaded.rows[idx].status != BeadsIssueStatus::Deferred)
            .collect();
        verified_blocked.sort_by(|&left, &right| {
            let ra = &loaded.rows[left];
            let rb = &loaded.rows[right];
            ra.priority
                .cmp(&rb.priority)
                .then_with(|| ra.seq.cmp(&rb.seq))
                .then_with(|| ra.id.cmp(&rb.id))
        });
        let bounds = kernel_compute_page_bounds(verified_blocked.len(), offset, limit);
        let mut out = Vec::with_capacity(bounds.page_len());
        for &idx in &verified_blocked[bounds.start..bounds.end] {
            out.push(hydrate_issue_from_conn(&guard, &loaded.rows[idx].id)?);
        }
        Ok(out)
    }

    /// `dep_add`: Add dependency edge `child_id -> blocker_id` inside `BEGIN IMMEDIATE`,
    /// running DFS cycle detection and rejecting self-loops and cycles fail-closed with
    /// [`BeadsError::DependencyCycleDetected`].
    pub fn dep_add(
        &self,
        child_id: &str,
        blocker_id: &str,
        dep_type: &str,
        actor: &str,
    ) -> Result<bool, BeadsError> {
        let child = child_id.trim();
        let blocker = blocker_id.trim();
        if child.is_empty() || blocker.is_empty() {
            return Err(BeadsError::InvalidArgument(
                "dep_add requires non-empty `child_id` and `blocker_id`".into(),
            ));
        }
        let dt = validate_dep_type(dep_type)?;
        let clean_actor = actor.trim();
        if clean_actor.is_empty() {
            return Err(BeadsError::InvalidArgument(
                "dep_add requires non-empty `actor`".into(),
            ));
        }

        let mut guard = self.lock_conn()?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_issue_exists(&tx, child)?;
        require_issue_exists(&tx, blocker)?;
        let now = now_iso_timestamp();
        let inserted = insert_dependency_in_tx(&tx, child, blocker, &dt, clean_actor, &now, true)?;
        if inserted {
            tx.execute(
                "UPDATE issues SET updated_at = ?1 WHERE id = ?2",
                params![now, child],
            )?;
        }
        tx.commit()?;
        Ok(inserted)
    }

    /// `dep_tree`: Render the full dependency tree starting at `root_id`.
    pub fn dep_tree(&self, root_id: &str) -> Result<String, BeadsError> {
        let guard = self.lock_conn()?;
        let root = hydrate_issue_from_conn(&guard, root_id.trim())?;
        let mut lines = vec![format!(
            "{} [{}] {}",
            root.id,
            root.status.as_str(),
            collapse_whitespace(&root.title)
        )];
        let mut visited = BTreeSet::new();
        visited.insert(root.id.clone());
        let mut truncated = false;

        walk_dep_tree(
            &guard,
            &root.id,
            "",
            &mut visited,
            &mut lines,
            &mut truncated,
        )?;

        if truncated {
            lines.push(format!(
                "... dependency tree truncated after {MAX_DEPENDENCY_TREE_LINES} lines"
            ));
        }
        Ok(lines.join("\n"))
    }

    /// `remember`: Persist a project key-value insight in `memories` inside `BEGIN IMMEDIATE`.
    pub fn remember(
        &self,
        text: &str,
        explicit_key: Option<&str>,
    ) -> Result<BeadsMemory, BeadsError> {
        let insight = text.trim();
        if insight.is_empty() {
            return Err(BeadsError::InvalidArgument(
                "memory text must not be empty".into(),
            ));
        }
        if insight.len() > MAX_MEMORY_BYTES {
            return Err(BeadsError::InvalidArgument(format!(
                "memory text exceeds {MAX_MEMORY_BYTES} byte limit"
            )));
        }

        let mut guard = self.lock_conn()?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let key = match explicit_key.map(str::trim).filter(|name| !name.is_empty()) {
            Some(explicit) => {
                validate_memory_key(explicit)?;
                explicit.to_owned()
            }
            None => allocate_memory_key(&tx, insight)?,
        };

        let now = now_iso_timestamp();
        tx.execute(
            "INSERT INTO memories (key, value, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?3)
             ON CONFLICT(key) DO UPDATE SET
                value = excluded.value,
                updated_at = excluded.updated_at",
            params![key, insight, now],
        )?;
        let mem = load_memory_from_conn(&tx, &key)?;
        tx.commit()?;
        Ok(mem)
    }

    /// `memory`: Retrieve a persistent project memory entry by `key`.
    pub fn memory(&self, key: &str) -> Result<BeadsMemory, BeadsError> {
        let clean = key.trim();
        validate_memory_key(clean)?;
        let guard = self.lock_conn()?;
        load_memory_from_conn(&guard, clean)
    }

    /// `memory_paged`: Retrieve a persistent project memory entry paged by character `offset`.
    pub fn memory_paged(
        &self,
        key: &str,
        offset: usize,
    ) -> Result<(BeadsMemory, PagedText), BeadsError> {
        let mem = self.memory(key)?;
        let paged = page_characters(
            &format!("Memory [{}]", mem.key),
            &mem.value,
            offset,
            BEADS_DETAIL_FIELD_CAP,
        )?;
        Ok((mem, paged))
    }

    /// List persistent memories with optional case-insensitive substring `query`.
    pub fn memories(
        &self,
        query: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<BeadsMemory>, BeadsError> {
        let guard = self.lock_conn()?;
        let needle = query.unwrap_or("").trim().to_owned();
        if needle.is_empty() {
            let mut stmt = guard.prepare(
                "SELECT key, value, created_at, updated_at FROM memories ORDER BY key ASC LIMIT ?1 OFFSET ?2",
            )?;
            let rows = stmt
                .query_map(
                    params![
                        i64::try_from(limit).unwrap_or(20),
                        i64::try_from(offset).unwrap_or(0),
                    ],
                    |row| {
                        Ok(BeadsMemory {
                            key: row.get(0)?,
                            value: row.get(1)?,
                            created_at: row.get(2)?,
                            updated_at: row.get(3)?,
                        })
                    },
                )?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        } else {
            let mut stmt = guard.prepare(
                "SELECT key, value, created_at, updated_at FROM memories
                 WHERE instr(lower(key), lower(?1)) > 0 OR instr(lower(value), lower(?1)) > 0
                 ORDER BY key ASC LIMIT ?2 OFFSET ?3",
            )?;
            let rows = stmt
                .query_map(
                    params![
                        needle,
                        i64::try_from(limit).unwrap_or(20),
                        i64::try_from(offset).unwrap_or(0),
                    ],
                    |row| {
                        Ok(BeadsMemory {
                            key: row.get(0)?,
                            value: row.get(1)?,
                            created_at: row.get(2)?,
                            updated_at: row.get(3)?,
                        })
                    },
                )?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        }
    }

    /// `prime`: Compact session-start summary of `in_progress` beads, top `ready` beads
    /// ordered by priority `0..=4`, and persistent project memories.
    pub fn prime(
        &self,
        query: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<String, BeadsError> {
        let bounded_limit = limit.clamp(1, 20);
        let in_progress = self.list(Some(BeadsIssueStatus::InProgress), 10, 0)?;
        let ready = self.ready(10, 0)?;
        let memories = self.memories(query, bounded_limit + 1, offset)?;
        let visible_memories = memories.chunks(bounded_limit).next().unwrap_or_default();

        let mut lines = vec![
            "# Native Beads workflow".to_owned(),
            String::new(),
            "Use ready work first, claim one issue atomically, record discovered dependencies, and close completed work with a reason."
                .to_owned(),
            String::new(),
            "## In-progress work".to_owned(),
        ];

        if in_progress.is_empty() {
            lines.push("- None".to_owned());
        } else {
            for issue in &in_progress {
                let holder = issue.assignee.as_deref().unwrap_or("unassigned");
                lines.push(format!(
                    "- {} [P{}] [{}] {} (claimed by {})",
                    issue.id,
                    issue.priority,
                    issue.issue_type.as_str(),
                    collapse_whitespace(&issue.title),
                    holder
                ));
            }
        }

        lines.push(String::new());
        lines.push("## Ready work".to_owned());
        if ready.is_empty() {
            lines.push("- None".to_owned());
        } else {
            for issue in &ready {
                lines.push(format!(
                    "- {} [P{}] [{}] {}",
                    issue.id,
                    issue.priority,
                    issue.issue_type.as_str(),
                    collapse_whitespace(&issue.title)
                ));
            }
        }

        lines.push(String::new());
        lines.push("## Persistent memories".to_owned());
        if visible_memories.is_empty() {
            lines.push("- None".to_owned());
        } else {
            for mem in visible_memories {
                let preview = truncate_preview(&mem.value, 2_000);
                lines.push(format!("- [{}] {}", mem.key, preview));
            }
            if memories.len() > bounded_limit {
                lines.push(format!(
                    "- ... more memories; call prime again with offset {}.",
                    offset + bounded_limit
                ));
            }
        }

        Ok(lines.join("\n"))
    }

    /// `stats`: Compute aggregate repository counts across statuses, frontier, DAG edges, and memories.
    #[expect(
        clippy::indexing_slicing,
        reason = "kernel graph indices match `loaded.rows` one to one"
    )]
    pub fn stats(&self) -> Result<BeadsStats, BeadsError> {
        let guard = self.lock_conn()?;
        let mut status_stmt =
            guard.prepare("SELECT status, COUNT(*) FROM issues GROUP BY status")?;
        let status_rows = status_stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    usize::try_from(row.get::<_, i64>(1)?).unwrap_or(0),
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut counts = BTreeMap::new();
        let mut total = 0_usize;
        for (st, count) in status_rows {
            total += count;
            counts.insert(st, count);
        }

        let dependencies = usize::try_from(guard.query_row::<i64, _, _>(
            "SELECT COUNT(*) FROM dependencies",
            [],
            |row| row.get(0),
        )?)
        .unwrap_or(0);
        let memories = usize::try_from(guard.query_row::<i64, _, _>(
            "SELECT COUNT(*) FROM memories",
            [],
            |row| row.get(0),
        )?)
        .unwrap_or(0);

        let loaded = load_beads_graph_state(&guard)?;
        let (ready_indices, blocked_indices) = loaded.graph.collect_ready_and_blocked();
        let ready = ready_indices
            .into_iter()
            .filter(|&idx| loaded.graph.is_bead_ready(idx))
            .count();
        let blocked = blocked_indices
            .into_iter()
            .filter(|&idx| loaded.rows[idx].status != BeadsIssueStatus::Deferred)
            .count();

        Ok(BeadsStats {
            total,
            open: counts.get("open").copied().unwrap_or(0),
            in_progress: counts.get("in_progress").copied().unwrap_or(0),
            closed: counts.get("closed").copied().unwrap_or(0),
            deferred: counts.get("deferred").copied().unwrap_or(0),
            ready,
            blocked,
            dependencies,
            memories,
            cycles: loaded.cycles,
        })
    }
}

// ============================================================================
// Internal SQLite WAL & Verus-Verified `oms-beads-kernel` Bridges
// ============================================================================

fn beads_agent_id(actor: &str) -> KernelBeadsAgentId {
    let mut hasher = Sha256::new();
    hasher.update(b"oms-beads-agent-v1:");
    hasher.update(actor.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = digest;
    KernelBeadsAgentId::new(u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]))
}

fn map_issue_type_to_kernel(issue_type: BeadsIssueType) -> KernelBeadIssueType {
    match issue_type {
        BeadsIssueType::Bug => KernelBeadIssueType::Bug,
        BeadsIssueType::Feature => KernelBeadIssueType::Feature,
        BeadsIssueType::Task => KernelBeadIssueType::Task,
        BeadsIssueType::Epic => KernelBeadIssueType::Epic,
        BeadsIssueType::Chore => KernelBeadIssueType::Chore,
    }
}

fn map_status_to_kernel(status: BeadsIssueStatus) -> KernelBeadStatus {
    match status {
        BeadsIssueStatus::Open => KernelBeadStatus::Open,
        BeadsIssueStatus::InProgress | BeadsIssueStatus::Deferred => KernelBeadStatus::InProgress,
        BeadsIssueStatus::Closed => KernelBeadStatus::Closed,
    }
}

fn build_kernel_bead_node(
    seq: u64,
    rev: u64,
    issue_type: BeadsIssueType,
    status: BeadsIssueStatus,
    priority: u8,
    assignee: &str,
) -> Result<KernelBeadNode, BeadsError> {
    let k_prio = KernelBeadPriority::new_checked(priority).map_err(|_| {
        BeadsError::InvalidArgument(format!("issue priority must be in 0..=4, got {priority}"))
    })?;
    let k_assignee = (!assignee.is_empty()).then(|| beads_agent_id(assignee));
    Ok(KernelBeadNode::new(
        KernelBeadId::new(seq),
        KernelBeadRev::new(rev),
        map_issue_type_to_kernel(issue_type),
        map_status_to_kernel(status),
        k_prio,
        k_assignee,
        None,
    ))
}

fn map_claim_kernel_error(
    kerr: BeadsKernelError,
    id: &str,
    cur_status: &str,
    cur_assignee: &str,
    expected_rev: u64,
    actual_rev: u64,
) -> BeadsError {
    match kerr {
        BeadsKernelError::RevisionMismatch => BeadsError::StaleRevision {
            id: id.to_owned(),
            expected: expected_rev,
            actual: actual_rev,
        },
        BeadsKernelError::BeadClosed | BeadsKernelError::BeadNotClosed => {
            BeadsError::InvalidClaimState {
                id: id.to_owned(),
                status: cur_status.to_owned(),
            }
        }
        BeadsKernelError::AlreadyClaimed { .. } | BeadsKernelError::NotClaimHolder => {
            BeadsError::AlreadyClaimed {
                id: id.to_owned(),
                holder: if cur_assignee.is_empty() {
                    "<unknown>".to_owned()
                } else {
                    cur_assignee.to_owned()
                },
            }
        }
        BeadsKernelError::CounterOverflow => {
            BeadsError::InvalidArgument("issue revision counter overflow".into())
        }
        BeadsKernelError::InvalidPriority => {
            BeadsError::InvalidArgument("issue priority must be in 0..=4".into())
        }
        other => {
            BeadsError::InvalidArgument(format!("beads kernel rejected transition: {other:?}"))
        }
    }
}

fn has_issues_rev_column(conn: &Connection) -> Result<bool, BeadsError> {
    let mut stmt = conn.prepare("PRAGMA table_info(issues)")?;
    let cols = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(cols.iter().any(|column| column == "rev"))
}

fn ensure_issues_rev_column(tx: &Transaction<'_>) -> Result<(), BeadsError> {
    if !has_issues_rev_column(tx)? {
        tx.execute_batch("ALTER TABLE issues ADD COLUMN rev INTEGER NOT NULL DEFAULT 1;")?;
    }
    Ok(())
}

struct BeadRowMeta {
    seq: u64,
    id: String,
    priority: u8,
    status: BeadsIssueStatus,
    created_at: String,
}

struct LoadedBeadsGraph {
    graph: KernelBeadsGraphState,
    rows: Vec<BeadRowMeta>,
    cycles: usize,
}

fn load_beads_graph_state(conn: &Connection) -> Result<LoadedBeadsGraph, BeadsError> {
    let mut stmt = conn.prepare(
        "SELECT seq, id, status, priority, issue_type, assignee, parent_id, created_at
         FROM issues
         ORDER BY seq ASC",
    )?;
    let raw_rows = stmt
        .query_map([], |row| {
            Ok((
                u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                u8::try_from(row.get::<_, i64>(3)?).unwrap_or(2),
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, String>(7)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut graph = KernelBeadsGraphState::new();
    let mut id_to_idx: BTreeMap<String, usize> = BTreeMap::new();
    let mut rows = Vec::with_capacity(raw_rows.len());

    for (seq, id, status_raw, priority, issue_type_raw, assignee, parent_id, created_at) in raw_rows
    {
        let status = BeadsIssueStatus::parse(&status_raw)?;
        let issue_type = BeadsIssueType::parse(&issue_type_raw)?;
        let k_prio = KernelBeadPriority::new_checked(priority).map_err(|_| {
            BeadsError::InvalidArgument(format!("issue priority must be in 0..=4, got {priority}"))
        })?;
        let parent_idx = parent_id
            .as_deref()
            .and_then(|parent| id_to_idx.get(parent).copied())
            .filter(|&pidx| pidx < graph.beads.len());

        let idx = graph
            .add_bead(
                KernelBeadId::new(seq),
                map_issue_type_to_kernel(issue_type),
                k_prio,
                parent_idx,
            )
            .map_err(|error| {
                BeadsError::InvalidArgument(format!(
                    "failed to load bead into kernel DAG: {error:?}"
                ))
            })?;

        match status {
            BeadsIssueStatus::Open => {}
            BeadsIssueStatus::InProgress | BeadsIssueStatus::Deferred => {
                let holder = if assignee.is_empty() {
                    KernelBeadsAgentId::new(0)
                } else {
                    beads_agent_id(&assignee)
                };
                graph
                    .claim_bead(idx, holder, KernelBeadRev::new(0))
                    .map_err(|error| {
                        BeadsError::InvalidArgument(format!(
                            "failed to project in-progress bead into kernel DAG: {error:?}"
                        ))
                    })?;
            }
            BeadsIssueStatus::Closed => {
                graph
                    .close_bead_at(idx, KernelBeadRev::new(0))
                    .map_err(|error| {
                        BeadsError::InvalidArgument(format!(
                            "failed to project closed bead into kernel DAG: {error:?}"
                        ))
                    })?;
            }
        }

        id_to_idx.insert(id.clone(), idx);
        rows.push(BeadRowMeta {
            seq,
            id,
            priority,
            status,
            created_at,
        });
    }

    let mut dep_stmt = conn.prepare(
        "SELECT DISTINCT issue_id, depends_on_id
         FROM dependencies
         WHERE type IN ('blocks', 'conditional-blocks', 'waits-for')
         ORDER BY issue_id, depends_on_id",
    )?;
    let dep_rows = dep_stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut cycles = 0_usize;
    for (child_id, blocker_id) in dep_rows {
        let (Some(&child_idx), Some(&blocker_idx)) =
            (id_to_idx.get(&child_id), id_to_idx.get(&blocker_id))
        else {
            continue;
        };
        match graph.add_blocking_edge(child_idx, blocker_idx) {
            Ok(()) | Err(BeadsKernelError::DuplicateEdge) => {}
            Err(BeadsKernelError::DependencyCycleDetected) => {
                cycles = cycles.saturating_add(1);
            }
            Err(other) => {
                return Err(BeadsError::InvalidArgument(format!(
                    "failed to project blocking edge into kernel DAG: {other:?}"
                )));
            }
        }
    }

    Ok(LoadedBeadsGraph {
        graph,
        rows,
        cycles,
    })
}

fn open_sqlite_wal(db_path: &Path) -> Result<Connection, BeadsError> {
    let conn = Connection::open(db_path)?;
    conn.execute_batch(
        "PRAGMA busy_timeout = 5000;
         PRAGMA foreign_keys = ON;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA temp_store = MEMORY;",
    )?;
    Ok(conn)
}

fn require_issue_exists(conn: &Connection, id: &str) -> Result<(), BeadsError> {
    let exists: Option<i64> = conn
        .query_row("SELECT 1 FROM issues WHERE id = ?1", params![id], |row| {
            row.get(0)
        })
        .optional()?;
    if exists.is_none() {
        return Err(BeadsError::IssueNotFound(id.to_owned()));
    }
    Ok(())
}

fn allocate_next_issue_id(tx: &Transaction<'_>) -> Result<String, BeadsError> {
    let prefix: String = tx
        .query_row(
            "SELECT value FROM meta WHERE key = 'issue_prefix'",
            [],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or_else(|| "bd".to_owned());

    let seq_raw: String = tx
        .query_row(
            "SELECT value FROM meta WHERE key = 'next_issue_seq'",
            [],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or_else(|| "1".to_owned());

    let mut seq: u64 = seq_raw.parse().unwrap_or(1);
    loop {
        let candidate = format!("{prefix}-{seq}");
        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM issues WHERE id = ?1",
                params![candidate],
                |row| row.get(0),
            )
            .optional()?;
        seq = seq.saturating_add(1);
        if exists.is_none() {
            tx.execute(
                "INSERT INTO meta (key, value) VALUES ('next_issue_seq', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![seq.to_string()],
            )?;
            return Ok(candidate);
        }
    }
}

/// Insert a directed dependency edge `child_id -> blocker_id` after verifying strict DAG acyclicity
/// via Verus-verified `oms_beads_kernel::dag::check_edge_would_create_cycle` inside `BEGIN IMMEDIATE`.
fn insert_dependency_in_tx(
    tx: &Transaction<'_>,
    child_id: &str,
    blocker_id: &str,
    dep_type: &str,
    actor: &str,
    created_at: &str,
    enforce_blocking_dag: bool,
) -> Result<bool, BeadsError> {
    if enforce_blocking_dag && is_blocking_dep_type(dep_type) {
        let mut id_stmt = tx.prepare("SELECT id FROM issues ORDER BY seq ASC")?;
        let idx_to_id: Vec<String> = id_stmt
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        let mut id_to_idx: BTreeMap<String, usize> = BTreeMap::new();
        for (idx, issue_id) in idx_to_id.iter().enumerate() {
            id_to_idx.insert(issue_id.clone(), idx);
        }

        let child_idx = *id_to_idx
            .get(child_id)
            .ok_or_else(|| BeadsError::IssueNotFound(child_id.to_owned()))?;
        let blocker_idx = *id_to_idx
            .get(blocker_id)
            .ok_or_else(|| BeadsError::IssueNotFound(blocker_id.to_owned()))?;

        let mut dep_stmt = tx.prepare(
            "SELECT DISTINCT issue_id, depends_on_id
             FROM dependencies
             WHERE type IN ('blocks', 'conditional-blocks', 'waits-for')
             ORDER BY issue_id, depends_on_id",
        )?;
        let raw_edges = dep_stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut kernel_edges: Vec<KernelDepEdge> = Vec::with_capacity(raw_edges.len());
        for (src, dst) in raw_edges {
            if let (Some(&src_idx), Some(&dst_idx)) = (id_to_idx.get(&src), id_to_idx.get(&dst)) {
                kernel_edges.push(KernelDepEdge::new(src_idx, dst_idx));
            }
        }

        if let Err(kerr) = kernel_check_edge_would_create_cycle(
            idx_to_id.len(),
            &kernel_edges,
            child_idx,
            blocker_idx,
        ) {
            return Err(match kerr {
                BeadsKernelError::DependencyCycleDetected => {
                    let cycle_path = reconstruct_cycle_witness(
                        &idx_to_id,
                        &kernel_edges,
                        child_idx,
                        blocker_idx,
                    );
                    BeadsError::DependencyCycleDetected {
                        child_id: child_id.to_owned(),
                        blocker_id: blocker_id.to_owned(),
                        cycle_path,
                    }
                }
                other => BeadsError::InvalidArgument(format!(
                    "DAG kernel rejected dependency `{child_id} -> {blocker_id}`: {other:?}"
                )),
            });
        }
    } else if child_id == blocker_id {
        return Err(BeadsError::DependencyCycleDetected {
            child_id: child_id.to_owned(),
            blocker_id: blocker_id.to_owned(),
            cycle_path: vec![child_id.to_owned(), blocker_id.to_owned()],
        });
    }

    let changed = tx.execute(
        "INSERT OR IGNORE INTO dependencies (issue_id, depends_on_id, type, created_at, created_by)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![child_id, blocker_id, dep_type, created_at, actor],
    )?;
    Ok(changed > 0)
}

/// Reconstruct a diagnostic cycle path `[child, blocker, ..., child]` after
/// `oms_beads_kernel::dag::check_edge_would_create_cycle` rejects an edge.
#[expect(
    clippy::indexing_slicing,
    reason = "the caller takes every node index from `idx_to_id`, which also sizes `parent` and `visited`"
)]
fn reconstruct_cycle_witness(
    idx_to_id: &[String],
    edges: &[KernelDepEdge],
    child_idx: usize,
    blocker_idx: usize,
) -> Vec<String> {
    if child_idx == blocker_idx {
        return vec![idx_to_id[child_idx].clone(), idx_to_id[blocker_idx].clone()];
    }
    let n = idx_to_id.len();
    let mut parent: Vec<Option<usize>> = vec![None; n];
    let mut visited = vec![false; n];
    let mut queue = std::collections::VecDeque::new();
    visited[blocker_idx] = true;
    queue.push_back(blocker_idx);

    while let Some(cur) = queue.pop_front() {
        if cur == child_idx {
            let mut rev_path = vec![idx_to_id[child_idx].clone()];
            let mut cursor = child_idx;
            while cursor != blocker_idx {
                let Some(prev) = parent[cursor] else {
                    break;
                };
                rev_path.push(idx_to_id[prev].clone());
                cursor = prev;
            }
            rev_path.push(idx_to_id[child_idx].clone());
            rev_path.reverse();
            return rev_path;
        }
        for edge in edges {
            if edge.child_idx == cur && !visited[edge.blocker_idx] {
                visited[edge.blocker_idx] = true;
                parent[edge.blocker_idx] = Some(cur);
                queue.push_back(edge.blocker_idx);
            }
        }
    }

    vec![idx_to_id[child_idx].clone(), idx_to_id[blocker_idx].clone()]
}

fn hydrate_issue_from_conn(conn: &Connection, id: &str) -> Result<BeadsIssue, BeadsError> {
    let row = conn
        .query_row(
            "SELECT id, rev, title, description, design, acceptance_criteria, notes,
                    status, priority, issue_type, assignee, parent_id,
                    created_at, created_by, updated_at, started_at, closed_at, close_reason
             FROM issues WHERE id = ?1",
            params![id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    u64::try_from(row.get::<_, i64>(1)?).unwrap_or(1),
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    u8::try_from(row.get::<_, i64>(8)?).unwrap_or(2),
                    row.get::<_, String>(9)?,
                    row.get::<_, String>(10)?,
                    row.get::<_, Option<String>>(11)?,
                    row.get::<_, String>(12)?,
                    row.get::<_, String>(13)?,
                    row.get::<_, String>(14)?,
                    row.get::<_, Option<String>>(15)?,
                    row.get::<_, Option<String>>(16)?,
                    row.get::<_, String>(17)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| BeadsError::IssueNotFound(id.to_owned()))?;

    let (
        issue_id,
        rev,
        title,
        description,
        design,
        acceptance_criteria,
        notes,
        status_raw,
        priority,
        issue_type_raw,
        assignee,
        parent_id,
        created_at,
        created_by,
        updated_at,
        started_at,
        closed_at,
        close_reason,
    ) = row;

    let status = BeadsIssueStatus::parse(&status_raw)?;
    let issue_type = BeadsIssueType::parse(&issue_type_raw)?;

    let mut dep_stmt = conn.prepare(
        "SELECT issue_id, depends_on_id, type, created_at, created_by
         FROM dependencies WHERE issue_id = ?1 ORDER BY type ASC, depends_on_id ASC",
    )?;
    let dependencies = dep_stmt
        .query_map(params![issue_id], |row| {
            let cb: String = row.get(4)?;
            Ok(BeadsDependency {
                issue_id: row.get(0)?,
                depends_on_id: row.get(1)?,
                dep_type: row.get(2)?,
                created_at: row.get(3)?,
                created_by: (!cb.is_empty()).then_some(cb),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut blk_stmt = conn.prepare(
        "SELECT d.depends_on_id, b.title, b.status
         FROM dependencies d
         LEFT JOIN issues b ON b.id = d.depends_on_id
         WHERE d.issue_id = ?1
           AND d.type IN ('blocks', 'conditional-blocks', 'waits-for')
           AND (b.id IS NULL OR b.status <> 'closed')
         ORDER BY d.depends_on_id ASC",
    )?;
    let blocked_by = blk_stmt
        .query_map(params![issue_id], |row| {
            Ok(BeadsBlockerSummary {
                id: row.get(0)?,
                title: row.get(1)?,
                status: row.get(2)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let dependent_count = usize::try_from(conn.query_row::<i64, _, _>(
        "SELECT COUNT(*) FROM dependencies WHERE depends_on_id = ?1",
        params![issue_id],
        |row| row.get(0),
    )?)
    .unwrap_or(0);

    let non_empty = |text: String| -> Option<String> { (!text.is_empty()).then_some(text) };

    Ok(BeadsIssue {
        id: issue_id,
        rev,
        title,
        status,
        priority,
        effective_priority: None,
        issue_type,
        assignee: non_empty(assignee),
        parent: parent_id,
        dependency_count: dependencies.len(),
        dependent_count,
        dependencies,
        blocked_by,
        description: non_empty(description),
        design: non_empty(design),
        acceptance_criteria: non_empty(acceptance_criteria),
        notes: non_empty(notes),
        created_at,
        created_by: non_empty(created_by),
        updated_at,
        started_at,
        closed_at,
        close_reason: non_empty(close_reason),
    })
}

fn walk_dep_tree(
    conn: &Connection,
    current_id: &str,
    indent: &str,
    visited: &mut BTreeSet<String>,
    lines: &mut Vec<String>,
    truncated: &mut bool,
) -> Result<(), BeadsError> {
    let mut dep_stmt = conn.prepare(
        "SELECT depends_on_id, type FROM dependencies WHERE issue_id = ?1 ORDER BY type ASC, depends_on_id ASC",
    )?;
    let deps = dep_stmt
        .query_map(params![current_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    for (idx, (target_id, dep_type)) in deps.iter().enumerate() {
        if lines.len() >= MAX_DEPENDENCY_TREE_LINES {
            *truncated = true;
            return Ok(());
        }
        let is_last = idx + 1 == deps.len();
        let connector = if is_last { "└─" } else { "├─" };
        let child_indent = if is_last {
            format!("{indent}   ")
        } else {
            format!("{indent}│  ")
        };

        let target_info: Option<(String, String)> = conn
            .query_row(
                "SELECT status, title FROM issues WHERE id = ?1",
                params![target_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        match target_info {
            Some((st, title)) => {
                lines.push(format!(
                    "{indent}{connector} {dep_type} -> {target_id} [{st}] {}",
                    collapse_whitespace(&title)
                ));
                if !visited.insert(target_id.clone()) {
                    if lines.len() < MAX_DEPENDENCY_TREE_LINES {
                        lines.push(format!("{child_indent}└─ (already shown)"));
                    }
                    continue;
                }
                walk_dep_tree(conn, target_id, &child_indent, visited, lines, truncated)?;
                if *truncated {
                    return Ok(());
                }
            }
            None => {
                lines.push(format!(
                    "{indent}{connector} {dep_type} -> {target_id} [missing]"
                ));
            }
        }
    }
    Ok(())
}

fn validate_memory_key(key: &str) -> Result<(), BeadsError> {
    if key.is_empty() || key.len() > MAX_MEMORY_KEY_BYTES {
        return Err(BeadsError::InvalidArgument(format!(
            "memory key must be 1..={MAX_MEMORY_KEY_BYTES} bytes"
        )));
    }
    if key.chars().any(char::is_control) {
        return Err(BeadsError::InvalidArgument(
            "memory key must not contain control characters".into(),
        ));
    }
    Ok(())
}

fn allocate_memory_key(conn: &Connection, text: &str) -> Result<String, BeadsError> {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in text.to_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch);
            prev_dash = false;
        } else if !slug.is_empty() && !prev_dash {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= 40 {
            break;
        }
    }
    let clean_slug = slug.trim_matches('-');
    let prefix = if clean_slug.is_empty() {
        "memory"
    } else {
        clean_slug
    };
    let digest = hex::encode(Sha256::digest(text.as_bytes()));
    for len in (16..=64).step_by(8) {
        #[expect(
            clippy::string_slice,
            reason = "a hex SHA-256 digest is 64 ASCII characters and `len` is at most 64"
        )]
        let candidate = format!("{prefix}-{}", &digest[..len]);
        let existing: Option<String> = conn
            .query_row(
                "SELECT value FROM memories WHERE key = ?1",
                params![candidate],
                |row| row.get(0),
            )
            .optional()?;
        if existing.as_deref().is_none_or(|value| value == text) {
            return Ok(candidate);
        }
    }
    Err(BeadsError::InvalidArgument(
        "unable to allocate collision-free memory key".into(),
    ))
}

fn load_memory_from_conn(conn: &Connection, key: &str) -> Result<BeadsMemory, BeadsError> {
    conn.query_row(
        "SELECT key, value, created_at, updated_at FROM memories WHERE key = ?1",
        params![key],
        |row| {
            Ok(BeadsMemory {
                key: row.get(0)?,
                value: row.get(1)?,
                created_at: row.get(2)?,
                updated_at: row.get(3)?,
            })
        },
    )
    .optional()?
    .ok_or_else(|| BeadsError::MemoryNotFound(key.to_owned()))
}

/// Character-indexed pagination helper faithful to `pagedText` in upstream `beads.ts`,
/// backed directly by Verus-verified `oms_beads_kernel::paging::compute_page_bounds`.
pub fn page_characters(
    label: &str,
    value: &str,
    offset: usize,
    page_cap: usize,
) -> Result<PagedText, BeadsError> {
    let chars: Vec<char> = value.chars().collect();
    let total = chars.len();
    if offset > total {
        return Err(BeadsError::InvalidArgument(format!(
            "`offset` ({offset}) exceeds the {total} character `{label}` length"
        )));
    }
    let bounds = kernel_compute_page_bounds(total, offset, page_cap);
    #[expect(
        clippy::indexing_slicing,
        reason = "page bounds satisfy start <= end <= total, which is `chars.len()`"
    )]
    let slice: String = chars[bounds.start..bounds.end].iter().collect();
    let next_offset = bounds.next_offset();
    let mut lines = vec![
        format!(
            "{label} characters {}-{} of {total}",
            bounds.start, bounds.end
        ),
        String::new(),
        slice.clone(),
    ];
    if let Some(next) = next_offset {
        lines.push(String::new());
        lines.push(format!(
            "... more; request the same value with offset {next}."
        ));
    }
    Ok(PagedText {
        label: label.to_owned(),
        slice,
        rendered: lines.join("\n"),
        offset: bounds.start,
        end_offset: bounds.end,
        total_chars: total,
        next_offset,
    })
}

fn collapse_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn truncate_preview(value: &str, max_chars: usize) -> String {
    let count = value.chars().count();
    if count <= max_chars {
        value.to_owned()
    } else {
        let prefix: String = value.chars().take(max_chars).collect();
        format!("{prefix}[...{}ch elided...]", count - max_chars)
    }
}

fn format_issue_line(issue: &BeadsIssue) -> String {
    let active_blockers = if matches!(
        issue.status,
        BeadsIssueStatus::Open | BeadsIssueStatus::InProgress
    ) {
        &issue.blocked_by[..]
    } else {
        &[]
    };

    let glyph = if active_blockers.is_empty() {
        match issue.status {
            BeadsIssueStatus::Open => "O",
            BeadsIssueStatus::InProgress => ">",
            BeadsIssueStatus::Closed => "X",
            BeadsIssueStatus::Deferred => "~",
        }
    } else {
        "!"
    };

    let mut line = format!(
        "{glyph} {} [P{}] [{}] {}",
        issue.id,
        issue.priority,
        issue.issue_type.as_str(),
        collapse_whitespace(&issue.title)
    );

    let mut qualifiers = Vec::new();
    if issue.status == BeadsIssueStatus::InProgress {
        match &issue.assignee {
            Some(holder) => qualifiers.push(format!("claimed by {}", collapse_whitespace(holder))),
            None => qualifiers.push("in progress".to_owned()),
        }
    }
    if !active_blockers.is_empty() {
        let shown: Vec<&str> = active_blockers
            .iter()
            .take(3)
            .map(|blocker| blocker.id.as_str())
            .collect();
        let rem = active_blockers.len().saturating_sub(shown.len());
        if rem > 0 {
            qualifiers.push(format!("blocked by: {}, ... +{rem} more", shown.join(", ")));
        } else {
            qualifiers.push(format!("blocked by: {}", shown.join(", ")));
        }
    }
    if let Some(ref parent) = issue.parent {
        qualifiers.push(format!("parent: {parent}"));
    }
    if !qualifiers.is_empty() {
        line.push_str(" (");
        line.push_str(&qualifiers.join("; "));
        line.push(')');
    }
    truncate_preview(&line, 4_000)
}

fn format_issue_detail(issue: &BeadsIssue) -> String {
    let mut lines = vec![format_issue_line(issue)];
    let mut append = |label: Option<&str>, val: Option<&String>| {
        let Some(body) = val.map(|text| text.trim()).filter(|text| !text.is_empty()) else {
            return;
        };
        lines.push(String::new());
        let preview = truncate_preview(body, BEADS_DETAIL_PREVIEW_CAP);
        match label {
            Some(heading) => lines.push(format!("{heading}: {preview}")),
            None => lines.push(preview),
        }
    };
    append(None, issue.description.as_ref());
    append(Some("Design"), issue.design.as_ref());
    append(Some("Acceptance"), issue.acceptance_criteria.as_ref());
    append(Some("Notes"), issue.notes.as_ref());
    append(Some("Close reason"), issue.close_reason.as_ref());
    lines.join("\n")
}

// ============================================================================
// Slot 3 `BeadsToolExecutor` (`oms_sdk::Tool`)
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BeadsToolArgs {
    op: String,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    ids: Option<Vec<String>>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    field: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default, alias = "issueType")]
    issue_type: Option<String>,
    #[serde(default)]
    priority: Option<u8>,
    #[serde(default, alias = "blocker")]
    parent: Option<String>,
    #[serde(default)]
    deps: Option<Vec<String>>,
    #[serde(default)]
    claim: Option<bool>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    design: Option<String>,
    #[serde(default, alias = "acceptance_criteria")]
    acceptance: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default, alias = "expectedRev")]
    expected_rev: Option<u64>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    offset: Option<usize>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    actor: Option<String>,
    #[serde(default, alias = "depType")]
    dep_type: Option<String>,
}

/// Slot 3 [`oms_sdk::Tool`] executor for the native Beads project issue & dependency-DAG tracker.
#[derive(Debug, Clone)]
pub struct BeadsToolExecutor {
    workspace_dir: PathBuf,
    shared_repo: Arc<Mutex<Option<BeadsRepository>>>,
}

impl BeadsToolExecutor {
    /// Create a [`BeadsToolExecutor`] anchored at `workspace_dir`.
    pub fn new(workspace_dir: impl Into<PathBuf>) -> Self {
        Self {
            workspace_dir: workspace_dir.into(),
            shared_repo: Arc::new(Mutex::new(None)),
        }
    }

    /// Create a [`BeadsToolExecutor`] wrapping an already-initialized [`BeadsRepository`].
    pub fn from_repository(repo: BeadsRepository) -> Self {
        let workspace_dir = repo.root().to_path_buf();
        Self {
            workspace_dir,
            shared_repo: Arc::new(Mutex::new(Some(repo))),
        }
    }

    /// Configured workspace root directory.
    pub fn workspace_dir(&self) -> &Path {
        &self.workspace_dir
    }

    fn open_or_cached_repo(&self) -> Result<BeadsRepository, BeadsError> {
        let mut guard = self
            .shared_repo
            .lock()
            .map_err(|_| BeadsError::InvalidArgument("beads executor mutex poisoned".into()))?;
        if let Some(repo) = guard.as_ref() {
            return Ok(repo.clone());
        }
        let repo = BeadsRepository::open(&self.workspace_dir)?;
        *guard = Some(repo.clone());
        Ok(repo)
    }

    fn init_repo(&self, prefix: Option<&str>) -> Result<BeadsRepository, BeadsError> {
        let mut guard = self
            .shared_repo
            .lock()
            .map_err(|_| BeadsError::InvalidArgument("beads executor mutex poisoned".into()))?;
        let repo = BeadsRepository::initialize(&self.workspace_dir, prefix)?;
        *guard = Some(repo.clone());
        Ok(repo)
    }

    fn actor_for_call(args: &BeadsToolArgs, invocation: &ToolInvocation) -> String {
        if let Some(explicit) = args
            .actor
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
        {
            return explicit.to_owned();
        }
        format!(
            "oms:session-{}:branch-{}",
            invocation.session_id.as_u64(),
            invocation.branch_id.as_u64()
        )
    }
}

fn collect_beads_ids(args: &BeadsToolArgs) -> Result<Vec<String>, SdkError> {
    let mut out = Vec::new();
    if let Some(ref single) = args.id {
        let trimmed = single.trim();
        if !trimmed.is_empty() {
            out.push(trimmed.to_owned());
        }
    }
    if let Some(ref many) = args.ids {
        for raw in many {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !out.iter().any(|x| x == trimmed) {
                out.push(trimmed.to_owned());
            }
        }
    }
    if out.len() > BEADS_BATCH_ID_CAP {
        return Err(SdkError::InvalidArgument(format!(
            "at most {BEADS_BATCH_ID_CAP} issue ids may be processed at once"
        )));
    }
    Ok(out)
}

fn build_issue_list_output(
    op: &str,
    fetched_plus_one: Vec<BeadsIssue>,
    empty_msg: &str,
    cap: usize,
    offset: usize,
) -> (String, serde_json::Value) {
    let truncated = fetched_plus_one.len() > cap;
    let visible: Vec<BeadsIssue> = fetched_plus_one.into_iter().take(cap).collect();
    let next_offset = truncated.then_some(offset + visible.len());

    let text = if visible.is_empty() {
        empty_msg.to_owned()
    } else {
        let mut lines: Vec<String> = visible.iter().map(format_issue_line).collect();
        if let Some(next) = next_offset {
            lines.push(format!(
                "... more issues; call {op} again with offset {next}."
            ));
        }
        lines.join("\n")
    };

    let details = serde_json::json!({
        "op": op,
        "issues": visible,
        "truncated": truncated,
        "nextOffset": next_offset,
    });
    (text, details)
}

#[async_trait]
impl Tool for BeadsToolExecutor {
    fn descriptor(&self) -> ToolDescriptor {
        #[expect(
            clippy::expect_used,
            reason = "the handle is a constant that passes validation, and `descriptor` cannot fail"
        )]
        let root_handle =
            ResourceHandleId::new(BEADS_WORKSPACE_ROOT_HANDLE).expect("static handle valid");
        ToolDescriptor {
            tool_id: BEADS_TOOL_ID.to_owned(),
            description: "Native SQLite WAL Beads project issue, strict dependency-DAG, atomic claim, and persistent project memory tracker."
                .to_owned(),
            input_schema_json: serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "op": {
                        "type": "string",
                        "enum": [
                            "init", "create", "update", "close", "show", "list",
                            "ready", "blocked", "dep_add", "dep_tree",
                            "remember", "memory", "prime", "stats"
                        ],
                        "description": "Native Beads operation."
                    },
                    "id": { "type": "string" },
                    "ids": { "type": "array", "items": { "type": "string" } },
                    "key": { "type": "string" },
                    "field": {
                        "type": "string",
                        "enum": ["description", "design", "acceptance_criteria", "notes", "close_reason"]
                    },
                    "title": { "type": "string" },
                    "description": { "type": "string" },
                    "issue_type": {
                        "type": "string",
                        "enum": ["bug", "feature", "task", "epic", "chore"]
                    },
                    "issueType": {
                        "type": "string",
                        "enum": ["bug", "feature", "task", "epic", "chore"]
                    },
                    "priority": { "type": "integer", "minimum": 0, "maximum": 4 },
                    "parent": { "type": "string" },
                    "blocker": { "type": "string" },
                    "deps": { "type": "array", "items": { "type": "string" } },
                    "claim": { "type": "boolean" },
                    "reason": { "type": "string" },
                    "notes": { "type": "string" },
                    "design": { "type": "string" },
                    "acceptance": { "type": "string" },
                    "text": { "type": "string" },
                    "status": {
                        "type": "string",
                        "enum": ["open", "in_progress", "closed", "deferred"]
                    },
                    "expected_rev": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Optional caller-observed issue revision for optimistic CAS updates."
                    },
                    "expectedRev": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Alias for expected_rev."
                    },
                    "limit": { "type": "integer", "minimum": 1 },
                    "offset": { "type": "integer", "minimum": 0 },
                    "query": { "type": "string" },
                    "prefix": { "type": "string" },
                    "actor": { "type": "string" },
                    "dep_type": { "type": "string" }
                },
                "required": ["op"]
            }),
            scheduling_class: SchedulingClass::Write,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Medium,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: vec![
                CapabilitySpec::FsRead {
                    root_handle: root_handle.clone(),
                    subpath: None,
                    constraints: FsConstraints {
                        max_read_bytes: None,
                        allow_list_dir: true,
                        allow_subdirectories: true,
                        allowed_extensions: Vec::new(),
                    },
                },
                CapabilitySpec::FsWrite {
                    root_handle,
                    subpath: None,
                    max_write_bytes: Some(16 * 1024 * 1024),
                },
            ],
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "beads invocation cancelled before execution".into(),
            ));
        }

        let args: BeadsToolArgs = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|error| {
                SdkError::InvalidArgument(format!("invalid beads tool arguments: {error}"))
            })?;

        let op = args.op.trim().to_owned();
        ctx.progress
            .emit(format!("executing beads op `{op}`"), None, None)
            .await?;

        let actor = Self::actor_for_call(&args, &invocation);
        let offset = args.offset.unwrap_or(0);
        let list_cap = match args.limit {
            None => BEADS_LIST_RESULT_CAP,
            Some(0) => {
                return Err(SdkError::InvalidArgument("`limit` must be >= 1".into()));
            }
            Some(n) => n.min(BEADS_LIST_RESULT_CAP),
        };

        let (text, details_json) = match op.as_str() {
            "init" => {
                let repo = self.init_repo(args.prefix.as_deref())?;
                let prefix = repo.prefix()?;
                let txt = format!(
                    "Initialized native Beads at {} with issue prefix `{prefix}`.",
                    repo.beads_dir().display()
                );
                (
                    txt.clone(),
                    serde_json::json!({
                        "op": "init",
                        "text": txt,
                        "prefix": prefix,
                        "root": repo.root().to_string_lossy(),
                    }),
                )
            }

            "create" => {
                let repo = self.open_or_cached_repo()?;
                let title = args
                    .title
                    .ok_or_else(|| SdkError::InvalidArgument("create requires `title`".into()))?;
                let issue_type = match args.issue_type {
                    Some(raw) => Some(BeadsIssueType::parse(&raw)?),
                    None => None,
                };
                let created = repo.create(CreateIssueInput {
                    title,
                    description: args.description,
                    issue_type,
                    priority: args.priority,
                    parent: args.parent,
                    deps: args.deps.unwrap_or_default(),
                    design: args.design,
                    acceptance: args.acceptance,
                    actor,
                })?;
                let txt = format!("Created {}", format_issue_line(&created));
                (
                    txt,
                    serde_json::json!({
                        "op": "create",
                        "issue": created,
                        "issues": [created],
                    }),
                )
            }

            "update" => {
                let repo = self.open_or_cached_repo()?;
                let id = args
                    .id
                    .ok_or_else(|| SdkError::InvalidArgument("update requires `id`".into()))?;
                let status = match args.status {
                    Some(raw) => Some(BeadsIssueStatus::parse(&raw)?),
                    None => None,
                };
                let updated = repo.update(UpdateIssueInput {
                    id,
                    claim: args.claim,
                    title: args.title,
                    description: args.description,
                    notes: args.notes,
                    design: args.design,
                    acceptance: args.acceptance,
                    priority: args.priority,
                    status,
                    expected_rev: args.expected_rev,
                    actor,
                })?;
                let txt = format!("Updated {}", format_issue_line(&updated));
                (
                    txt,
                    serde_json::json!({
                        "op": "update",
                        "issue": updated,
                        "issues": [updated],
                    }),
                )
            }

            "close" => {
                let repo = self.open_or_cached_repo()?;
                let ids = collect_beads_ids(&args)?;
                if ids.is_empty() {
                    return Err(SdkError::InvalidArgument(
                        "close requires `id` or `ids`".into(),
                    ));
                }
                let closed = repo.close(&ids, args.reason.as_deref())?;
                let txt = closed
                    .iter()
                    .map(|i| format!("Closed {}", format_issue_line(i)))
                    .collect::<Vec<_>>()
                    .join("\n");
                (
                    txt,
                    serde_json::json!({
                        "op": "close",
                        "issues": closed,
                    }),
                )
            }

            "show" => {
                let repo = self.open_or_cached_repo()?;
                let ids = collect_beads_ids(&args)?;
                if ids.is_empty() {
                    return Err(SdkError::InvalidArgument(
                        "show requires `id` or `ids`".into(),
                    ));
                }
                if let Some(raw_field) = args.field {
                    let [id] = ids.as_slice() else {
                        return Err(SdkError::InvalidArgument(
                            "paged show with `field` requires exactly one issue id".into(),
                        ));
                    };
                    let field = BeadsShowField::parse(&raw_field)?;
                    let (issue, paged) = repo.show_field_paged(id, field, offset)?;
                    (
                        paged.rendered.clone(),
                        serde_json::json!({
                            "op": "show",
                            "issues": [issue],
                            "text": paged.rendered,
                            "nextOffset": paged.next_offset,
                        }),
                    )
                } else {
                    if ids.len() > BEADS_SHOW_ID_CAP {
                        return Err(SdkError::InvalidArgument(format!(
                            "at most {BEADS_SHOW_ID_CAP} issue ids may be shown inline at once"
                        )));
                    }
                    let issues = repo.show(&ids)?;
                    let txt = issues
                        .iter()
                        .map(format_issue_detail)
                        .collect::<Vec<_>>()
                        .join("\n\n");
                    (
                        txt.clone(),
                        serde_json::json!({
                            "op": "show",
                            "issues": issues,
                            "text": txt,
                        }),
                    )
                }
            }

            "list" => {
                let repo = self.open_or_cached_repo()?;
                let status = match args.status {
                    Some(raw) => Some(BeadsIssueStatus::parse(&raw)?),
                    None => None,
                };
                let fetched = repo.list(status, list_cap + 1, offset)?;
                build_issue_list_output("list", fetched, "No issues found.", list_cap, offset)
            }

            "ready" => {
                let repo = self.open_or_cached_repo()?;
                let fetched = repo.ready(list_cap + 1, offset)?;
                build_issue_list_output(
                    "ready",
                    fetched,
                    "No ready work — every open issue is blocked or claimed.",
                    list_cap,
                    offset,
                )
            }

            "blocked" => {
                let repo = self.open_or_cached_repo()?;
                let fetched = repo.blocked(list_cap + 1, offset)?;
                build_issue_list_output("blocked", fetched, "No blocked issues.", list_cap, offset)
            }

            "dep_add" => {
                let repo = self.open_or_cached_repo()?;
                let child = args.id.ok_or_else(|| {
                    SdkError::InvalidArgument(
                        "dep_add requires `id` (the dependent child issue)".into(),
                    )
                })?;
                let blocker = args.parent.ok_or_else(|| {
                    SdkError::InvalidArgument(
                        "dep_add requires `parent` (the blocking issue)".into(),
                    )
                })?;
                let dep_type = args.dep_type.as_deref().unwrap_or("blocks");
                let inserted = repo.dep_add(&child, &blocker, dep_type, &actor)?;
                let txt = if inserted {
                    format!("{child} now depends on {blocker}.")
                } else {
                    format!("{child} already depends on {blocker}.")
                };
                (
                    txt.clone(),
                    serde_json::json!({
                        "op": "dep_add",
                        "inserted": inserted,
                        "text": txt,
                    }),
                )
            }

            "dep_tree" => {
                let repo = self.open_or_cached_repo()?;
                let id = args
                    .id
                    .ok_or_else(|| SdkError::InvalidArgument("dep_tree requires `id`".into()))?;
                let tree = repo.dep_tree(&id)?;
                let paged = page_characters(
                    &format!("{id} dependency tree"),
                    &tree,
                    offset,
                    BEADS_DETAIL_FIELD_CAP,
                )?;
                (
                    paged.rendered.clone(),
                    serde_json::json!({
                        "op": "dep_tree",
                        "text": paged.rendered,
                        "nextOffset": paged.next_offset,
                    }),
                )
            }

            "remember" => {
                let repo = self.open_or_cached_repo()?;
                let insight = args.text.ok_or_else(|| {
                    SdkError::InvalidArgument(
                        "remember requires `text` (the insight to store)".into(),
                    )
                })?;
                let mem = repo.remember(&insight, args.key.as_deref())?;
                let txt = format!(
                    "Remembered [{}]: {}",
                    mem.key,
                    truncate_preview(&mem.value, BEADS_DETAIL_FIELD_CAP)
                );
                (
                    txt.clone(),
                    serde_json::json!({
                        "op": "remember",
                        "key": mem.key,
                        "memory": mem,
                        "text": txt,
                    }),
                )
            }

            "memory" => {
                let repo = self.open_or_cached_repo()?;
                let key = args
                    .key
                    .ok_or_else(|| SdkError::InvalidArgument("memory requires `key`".into()))?;
                let (mem, paged) = repo.memory_paged(&key, offset)?;
                (
                    paged.rendered.clone(),
                    serde_json::json!({
                        "op": "memory",
                        "key": mem.key,
                        "text": paged.rendered,
                        "nextOffset": paged.next_offset,
                    }),
                )
            }

            "prime" => {
                let repo = self.open_or_cached_repo()?;
                let cap = args.limit.unwrap_or(20).clamp(1, 20);
                let txt = repo.prime(args.query.as_deref(), offset, cap)?;
                (
                    txt.clone(),
                    serde_json::json!({
                        "op": "prime",
                        "text": txt,
                    }),
                )
            }

            "stats" => {
                let repo = self.open_or_cached_repo()?;
                let stats = repo.stats()?;
                let txt = format!(
                    "Issues: {}\nOpen: {}\nIn progress: {}\nClosed: {}\nDeferred: {}\nReady: {}\nBlocked: {}\nDependencies: {}\nMemories: {}\nBlocking cycles: {}",
                    stats.total,
                    stats.open,
                    stats.in_progress,
                    stats.closed,
                    stats.deferred,
                    stats.ready,
                    stats.blocked,
                    stats.dependencies,
                    stats.memories,
                    stats.cycles
                );
                (
                    txt,
                    serde_json::json!({
                        "op": "stats",
                        "stats": stats,
                    }),
                )
            }

            other => {
                return Err(SdkError::InvalidArgument(format!(
                    "unsupported beads operation `{other}`"
                )));
            }
        };

        let bounded_text = truncate_preview(&text, BEADS_TOOL_TEXT_CAP);
        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text { text: bounded_text }],
            details_json,
            is_error: false,
            artifacts: Vec::new(),
        })
    }
}
