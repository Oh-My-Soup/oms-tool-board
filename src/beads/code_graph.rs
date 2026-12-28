//! Incremental, confined workspace code-graph SQLite index for native Beads.
//!
//! Traverses workspace source trees strictly through [`oms_platform_fs_safe::ConfinedRoot`]
//! without ever following symlinks, extracts file hashes, language tags, symbols, and
//! import/module edges under hard pre-allocation caps (`CS-37`), stages runs into isolated
//! generation tables, and persists `.beads/oms-graph.sqlite` strictly through handle-confined
//! atomic writes (`Connection::open_in_memory()` + `rusqlite::serialize` + `ConfinedRoot`) with
//! zero ambient SQLite/WAL/SHM pathname opens and exact `FsWrite` byte-budget metering.

mod capability;
mod error;
mod extract;
mod indexer;
mod provenance;
mod query;
mod query_exec;
mod schema;
mod staging;
mod store;
mod tool_op;
mod walk;

use std::collections::BTreeMap;

use oms_contracts::RelativeResourcePath;
use oms_platform_fs_safe::MAX_PATH_DEPTH;
use serde::{Deserialize, Serialize};

pub(crate) use self::{
    capability::required_capabilities_for_index,
    tool_op::{CodeGraphToolArgs, execute_code_graph_op},
};
pub use self::{
    error::CodeGraphError,
    indexer::{BeadsCodeGraphIndexer, ClockFn},
    store::BeadsCodeGraphStore,
};

/// SQLite WAL database filename for the derived Beads code-graph index inside `.beads/`.
pub const CODE_GRAPH_DATABASE_FILE: &str = "oms-graph.sqlite";

/// Current SQLite schema `PRAGMA user_version` for [`BeadsCodeGraphStore`].
pub const CODE_GRAPH_SCHEMA_VERSION: i64 = 2;

/// Minimum defensible `FsWrite.max_write_bytes` grant required before initializing or mutating
/// the SQLite WAL code-graph database, WAL/SHM sidecars, and `.beads/.gitignore` (`256 KiB`).
pub const MIN_CODE_GRAPH_WRITE_BUDGET_BYTES: u64 = 256 * 1024;

/// Default maximum workspace files indexed in a single run.
pub const DEFAULT_MAX_FILES: usize = 20_000;

/// Hard upper bound on `max_files` (`CS-37`).
pub const HARD_MAX_FILES: usize = 50_000;

/// Default maximum source file size in bytes read for hashing and extraction (`1 MiB`).
pub const DEFAULT_MAX_FILE_BYTES: usize = 1024 * 1024;

/// Hard upper bound on `max_file_bytes` (`8 MiB`, `CS-37`).
pub const HARD_MAX_FILE_BYTES: usize = 8 * 1024 * 1024;

/// Default maximum extracted symbols stored per file.
pub const DEFAULT_MAX_SYMBOLS_PER_FILE: usize = 512;

/// Hard upper bound on `max_symbols_per_file` (`CS-37`).
pub const HARD_MAX_SYMBOLS_PER_FILE: usize = 4_096;

/// Default maximum extracted import/module edges stored per file.
pub const DEFAULT_MAX_EDGES_PER_FILE: usize = 512;

/// Hard upper bound on `max_edges_per_file` (`CS-37`).
pub const HARD_MAX_EDGES_PER_FILE: usize = 4_096;

/// Default maximum results returned by a single code-graph query.
pub const DEFAULT_MAX_QUERY_RESULTS: usize = 100;

/// Hard upper bound on `max_query_results` (`CS-37`).
pub const HARD_MAX_QUERY_RESULTS: usize = 1_000;

/// Default directory traversal depth beneath workspace root.
pub const DEFAULT_MAX_WALK_DEPTH: usize = 32;

/// Hard upper bound on include or exclude glob pattern counts (`CS-37`).
pub const MAX_PATTERN_COUNT: usize = 128;

/// Hard upper bound on query text length in bytes (`CS-37`).
pub const MAX_QUERY_LEN: usize = 512;

/// Hard upper bound on stored symbol identifier byte length (`CS-37`).
pub const MAX_SYMBOL_NAME_BYTES: usize = 256;

/// Hard upper bound on stored import/edge target byte length (`CS-37`).
pub const MAX_IMPORT_TARGET_BYTES: usize = 512;

/// Number of file mutations committed per SQLite `BEGIN IMMEDIATE` batch transaction.
pub const INDEX_BATCH_SIZE: usize = 200;

/// Maximum warning messages retained in [`CodeGraphIndexReport::warnings`] (`CS-37`).
pub const MAX_REPORT_WARNINGS: usize = 32;

/// Configuration for [`BeadsCodeGraphIndexer`] with hard pre-allocation caps (`CS-37`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeGraphConfig {
    /// Optional glob include patterns (empty includes all discovered workspace files).
    #[serde(default)]
    pub include_patterns: Vec<String>,
    /// Optional glob exclude patterns (`.beads/**` and `.git/**` are always excluded).
    #[serde(default)]
    pub exclude_patterns: Vec<String>,
    /// Maximum workspace files indexed per run (`1..=HARD_MAX_FILES`).
    pub max_files: usize,
    /// Maximum file size in bytes read for hashing and extraction (`1..=HARD_MAX_FILE_BYTES`).
    pub max_file_bytes: usize,
    /// Maximum extracted symbols retained per file (`1..=HARD_MAX_SYMBOLS_PER_FILE`).
    pub max_symbols_per_file: usize,
    /// Maximum extracted import/module edges retained per file (`1..=HARD_MAX_EDGES_PER_FILE`).
    pub max_edges_per_file: usize,
    /// Maximum entries returned by a single query (`1..=HARD_MAX_QUERY_RESULTS`).
    pub max_query_results: usize,
    /// Maximum directory traversal depth (`1..=oms_platform_fs_safe::MAX_PATH_DEPTH`).
    pub max_depth: usize,
    /// Optional workspace-relative subpath restricting traversal and pruning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath: Option<String>,
    /// Whether to skip `.git` and honor `.gitignore` files via confined reads.
    pub respect_gitignore: bool,
    /// Whether to traverse dot-prefixed entries (excluding `.git` and `.beads`).
    pub include_hidden: bool,
    /// When `true`, forces re-hashing and re-extracting every discovered file.
    pub force_full: bool,
}

impl Default for CodeGraphConfig {
    fn default() -> Self {
        Self {
            include_patterns: Vec::new(),
            exclude_patterns: Vec::new(),
            max_files: DEFAULT_MAX_FILES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_symbols_per_file: DEFAULT_MAX_SYMBOLS_PER_FILE,
            max_edges_per_file: DEFAULT_MAX_EDGES_PER_FILE,
            max_query_results: DEFAULT_MAX_QUERY_RESULTS,
            max_depth: DEFAULT_MAX_WALK_DEPTH,
            subpath: None,
            respect_gitignore: true,
            include_hidden: false,
            force_full: false,
        }
    }
}

impl CodeGraphConfig {
    /// Validate all pre-allocation caps and path fields fail-closed (`CS-37`).
    pub fn validate(&self) -> Result<(), CodeGraphError> {
        validate_bound("max_files", self.max_files, 1, HARD_MAX_FILES)?;
        validate_bound(
            "max_file_bytes",
            self.max_file_bytes,
            1,
            HARD_MAX_FILE_BYTES,
        )?;
        validate_bound(
            "max_symbols_per_file",
            self.max_symbols_per_file,
            1,
            HARD_MAX_SYMBOLS_PER_FILE,
        )?;
        validate_bound(
            "max_edges_per_file",
            self.max_edges_per_file,
            1,
            HARD_MAX_EDGES_PER_FILE,
        )?;
        validate_bound(
            "max_query_results",
            self.max_query_results,
            1,
            HARD_MAX_QUERY_RESULTS,
        )?;
        validate_bound("max_depth", self.max_depth, 1, MAX_PATH_DEPTH)?;
        if self.include_patterns.len() > MAX_PATTERN_COUNT {
            return Err(CodeGraphError::InvalidConfig(format!(
                "include_patterns count {} exceeds cap {MAX_PATTERN_COUNT}",
                self.include_patterns.len()
            )));
        }
        if self.exclude_patterns.len() > MAX_PATTERN_COUNT {
            return Err(CodeGraphError::InvalidConfig(format!(
                "exclude_patterns count {} exceeds cap {MAX_PATTERN_COUNT}",
                self.exclude_patterns.len()
            )));
        }
        for pattern in self
            .include_patterns
            .iter()
            .chain(self.exclude_patterns.iter())
        {
            if pattern.len() > 512 {
                return Err(CodeGraphError::InvalidConfig(
                    "glob pattern exceeds 512 bytes".into(),
                ));
            }
        }
        if let Some(ref raw_subpath) = self.subpath {
            let trimmed = raw_subpath.trim();
            if !trimmed.is_empty() {
                RelativeResourcePath::parse(trimmed).map_err(|err| {
                    CodeGraphError::InvalidPath(format!("invalid subpath `{trimmed}`: {err}"))
                })?;
            }
        }
        Ok(())
    }

    /// Return the validated non-empty subpath, if configured.
    pub fn normalized_subpath(&self) -> Result<Option<RelativeResourcePath>, CodeGraphError> {
        match self.subpath.as_deref().map(str::trim) {
            None | Some("") => Ok(None),
            Some(raw) => RelativeResourcePath::parse(raw).map(Some).map_err(|err| {
                CodeGraphError::InvalidPath(format!("invalid subpath `{raw}`: {err}"))
            }),
        }
    }

    /// Set `max_files`.
    pub const fn with_max_files(mut self, max_files: usize) -> Self {
        self.max_files = max_files;
        self
    }

    /// Set `max_file_bytes`.
    pub const fn with_max_file_bytes(mut self, max_file_bytes: usize) -> Self {
        self.max_file_bytes = max_file_bytes;
        self
    }

    /// Set `max_symbols_per_file`.
    pub const fn with_max_symbols_per_file(mut self, max_symbols_per_file: usize) -> Self {
        self.max_symbols_per_file = max_symbols_per_file;
        self
    }

    /// Set `max_edges_per_file`.
    pub const fn with_max_edges_per_file(mut self, max_edges_per_file: usize) -> Self {
        self.max_edges_per_file = max_edges_per_file;
        self
    }

    /// Set `max_query_results`.
    pub const fn with_max_query_results(mut self, max_query_results: usize) -> Self {
        self.max_query_results = max_query_results;
        self
    }

    /// Set `max_depth`.
    pub const fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = max_depth;
        self
    }

    /// Restrict indexing to a workspace-relative `subpath`.
    pub fn with_subpath(mut self, subpath: impl Into<String>) -> Self {
        self.subpath = Some(subpath.into());
        self
    }

    /// Enable or disable forced full re-extraction (`force_full`).
    pub const fn with_force_full(mut self, force_full: bool) -> Self {
        self.force_full = force_full;
        self
    }

    /// Set glob include patterns.
    pub fn with_include_patterns(mut self, patterns: Vec<String>) -> Self {
        self.include_patterns = patterns;
        self
    }

    /// Set glob exclude patterns.
    pub fn with_exclude_patterns(mut self, patterns: Vec<String>) -> Self {
        self.exclude_patterns = patterns;
        self
    }
}

fn validate_bound(name: &str, value: usize, min: usize, max: usize) -> Result<(), CodeGraphError> {
    if value < min || value > max {
        return Err(CodeGraphError::InvalidConfig(format!(
            "`{name}` value {value} is outside allowed range {min}..={max}"
        )));
    }
    Ok(())
}

/// Sub-mode for the `beads` tool `op: "index"` action.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeGraphMode {
    /// Incremental reindex skipping unchanged files via mtime/size and SHA-256 checks.
    #[default]
    Incremental,
    /// Full reindex re-hashing and re-extracting every discovered workspace file.
    Full,
    /// Read-only index status summary (requires only `FsRead`).
    Status,
    /// Read-only symbol, import/edge, and file lookup (requires only `FsRead`).
    Query,
}

impl CodeGraphMode {
    /// Parse a sub-mode string accepted by `beads` `op: "index"`.
    pub fn parse(raw: &str) -> Result<Self, CodeGraphError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "incremental" | "update" => Ok(Self::Incremental),
            "full" | "reindex" | "rebuild" => Ok(Self::Full),
            "status" => Ok(Self::Status),
            "query" | "symbols" | "symbol" | "imports" | "import" | "files" | "file" => {
                Ok(Self::Query)
            }
            other => Err(CodeGraphError::InvalidConfig(format!(
                "unsupported code-graph index mode `{}` (expected incremental, full, status, or query)",
                oms_sdk::sanitize_terminal_text(other)
            ))),
        }
    }

    /// Canonical lowercase mode identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Incremental => "incremental",
            Self::Full => "full",
            Self::Status => "status",
            Self::Query => "query",
        }
    }

    /// Whether executing this mode writes to `.beads/oms-graph.sqlite`.
    pub const fn requires_write(self) -> bool {
        matches!(self, Self::Incremental | Self::Full)
    }
}

/// Extracted code symbol classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeGraphSymbolKind {
    Function,
    Method,
    Struct,
    Enum,
    Trait,
    Interface,
    Class,
    TypeAlias,
    Const,
    Static,
    Module,
    Macro,
    Namespace,
}

impl CodeGraphSymbolKind {
    /// Canonical lowercase storage tag.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Function => "function",
            Self::Method => "method",
            Self::Struct => "struct",
            Self::Enum => "enum",
            Self::Trait => "trait",
            Self::Interface => "interface",
            Self::Class => "class",
            Self::TypeAlias => "type_alias",
            Self::Const => "const",
            Self::Static => "static",
            Self::Module => "module",
            Self::Macro => "macro",
            Self::Namespace => "namespace",
        }
    }

    /// Parse a persisted storage tag.
    pub fn parse(raw: &str) -> Self {
        match raw {
            "method" => Self::Method,
            "struct" => Self::Struct,
            "enum" => Self::Enum,
            "trait" => Self::Trait,
            "interface" => Self::Interface,
            "class" => Self::Class,
            "type_alias" => Self::TypeAlias,
            "const" => Self::Const,
            "static" => Self::Static,
            "module" => Self::Module,
            "macro" => Self::Macro,
            "namespace" => Self::Namespace,
            _ => Self::Function,
        }
    }
}

/// Extracted import / module dependency edge classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeGraphEdgeKind {
    Import,
    Module,
    Include,
    ReExport,
    Require,
}

impl CodeGraphEdgeKind {
    /// Canonical lowercase storage tag.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Import => "import",
            Self::Module => "module",
            Self::Include => "include",
            Self::ReExport => "re_export",
            Self::Require => "require",
        }
    }

    /// Parse a persisted storage tag.
    pub fn parse(raw: &str) -> Self {
        match raw {
            "module" => Self::Module,
            "include" => Self::Include,
            "re_export" => Self::ReExport,
            "require" => Self::Require,
            _ => Self::Import,
        }
    }
}

/// Classification of a file mutation recorded in an index run audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeGraphChangeKind {
    Added,
    Changed,
    Removed,
}

impl CodeGraphChangeKind {
    /// Canonical lowercase storage tag.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Changed => "changed",
            Self::Removed => "removed",
        }
    }

    /// Parse a persisted storage tag.
    pub fn parse(raw: &str) -> Self {
        match raw {
            "added" => Self::Added,
            "removed" => Self::Removed,
            _ => Self::Changed,
        }
    }
}

/// Query target filter for [`BeadsCodeGraphStore::query`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeGraphQueryKind {
    #[default]
    All,
    Symbol,
    Import,
    File,
}

impl CodeGraphQueryKind {
    /// Parse a query kind string.
    pub fn parse(raw: &str) -> Result<Self, CodeGraphError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "all" => Ok(Self::All),
            "symbol" | "symbols" => Ok(Self::Symbol),
            "import" | "imports" | "edge" | "edges" => Ok(Self::Import),
            "file" | "files" => Ok(Self::File),
            other => Err(CodeGraphError::InvalidConfig(format!(
                "unsupported code-graph query kind `{}` (expected all, symbol, import, or file)",
                oms_sdk::sanitize_terminal_text(other)
            ))),
        }
    }

    /// Canonical lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Symbol => "symbol",
            Self::Import => "import",
            Self::File => "file",
        }
    }
}

/// Indexed workspace file record stored in [`BeadsCodeGraphStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeGraphFile {
    pub id: i64,
    pub path: String,
    pub content_hash: Option<String>,
    pub size_bytes: u64,
    pub mtime_secs: u64,
    pub language: String,
    pub indexed_at: String,
    pub run_id: String,
    pub oversized: bool,
    pub symbols_truncated: bool,
    pub edges_truncated: bool,
}

/// Indexed source symbol record stored in [`BeadsCodeGraphStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeGraphSymbol {
    pub file_path: String,
    pub name: String,
    pub kind: CodeGraphSymbolKind,
    pub line: usize,
    pub visibility: String,
    pub signature: String,
}

/// Indexed import/module edge record stored in [`BeadsCodeGraphStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeGraphEdge {
    pub source_path: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_path: Option<String>,
    pub kind: CodeGraphEdgeKind,
    pub line: usize,
}

/// Recorded execution run of [`BeadsCodeGraphIndexer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeGraphIndexRun {
    pub id: String,
    pub started_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    pub heartbeat_at: String,
    pub files_scanned: usize,
    pub files_changed: usize,
    pub files_removed: usize,
    pub files_skipped_mtime: usize,
    pub files_skipped_hash: usize,
    pub partial_coverage: bool,
    pub aborted: bool,
}

/// File-level change event recorded during an index run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeGraphChange {
    pub run_id: String,
    pub kind: CodeGraphChangeKind,
    pub ref_path: String,
    pub detail_json: String,
}

/// Summary report returned by [`BeadsCodeGraphIndexer::index`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeGraphIndexReport {
    pub run_id: String,
    pub mode: CodeGraphMode,
    pub files_scanned: usize,
    pub files_added: usize,
    pub files_changed: usize,
    pub files_removed: usize,
    pub files_skipped_mtime: usize,
    pub files_skipped_hash: usize,
    pub files_skipped_oversized: usize,
    pub symlinks_skipped: usize,
    pub symbols_indexed: usize,
    pub edges_indexed: usize,
    pub partial_coverage: bool,
    pub indexed_at: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Read-only status summary returned by [`BeadsCodeGraphStore::status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeGraphStatusReport {
    pub indexed: bool,
    pub total_files: usize,
    pub total_symbols: usize,
    pub total_edges: usize,
    pub oversized_files: usize,
    pub partial_coverage: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_indexed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_id: Option<String>,
    #[serde(default)]
    pub languages: BTreeMap<String, usize>,
}

/// Query parameters for [`BeadsCodeGraphStore::query`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeGraphQuery {
    /// Substring query matched case-insensitively against symbol names, import targets, or paths.
    #[serde(default)]
    pub query: String,
    /// Target entity filter (`all`, `symbol`, `import`, or `file`).
    #[serde(default)]
    pub kind: CodeGraphQueryKind,
    /// Optional workspace-relative subpath filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Optional exact lowercase language tag filter (e.g. `"rust"`, `"typescript"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// Optional result limit (clamped to `1..=HARD_MAX_QUERY_RESULTS`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// Bounded read-only query response returned by [`BeadsCodeGraphStore::query`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeGraphQueryResult {
    pub indexed: bool,
    pub query: String,
    pub kind: CodeGraphQueryKind,
    pub files: Vec<CodeGraphFile>,
    pub symbols: Vec<CodeGraphSymbol>,
    pub edges: Vec<CodeGraphEdge>,
    pub truncated: bool,
}
